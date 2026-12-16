# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The board's own time limit. ARTEX lets anyone remove or extend a task's limit, so the daemon pauses a task that
runs past the limit the board set. Like ARTEX, it counts running time only: time the board sees the task paused is
given back. It pauses a task once: resuming it afterwards is an operator's audited choice."""

import datetime as dt

from django.utils import timezone

from artex.client import VersionNotAllowed, definite, is_terminal
from audit.log import AuditError, OutcomeNotLogged

from ..models import Run

# ARTEX settles a timed-out task, giving workers up to 90 s to drain, before it reports the end.
GRACE = dt.timedelta(minutes=5)


def describe(seconds):
    """1 h 30 min, 45 min or 30 s."""
    h, rest = divmod(max(int(seconds), 0), 3600)
    m, s = divmod(rest, 60)
    parts = [f'{h} h' if h else '', f'{m} min' if m else '', f'{s} s' if s and not h else '']
    return ' '.join(p for p in parts if p) or '0 s'


def is_paused(task):
    return bool(task.get('paused')) or task.get('status') == 'paused'


def _held(since, now):
    return max(int((now - since).total_seconds()), 0)


def track(run, task, now, revived_from='', ended_at=None):
    """Move the run's clock on from what a sync sees of a live task. The clock starts when the task is first seen
    running; a task paused before it ever ran reports "paused" too. ended_at is when a revived task was seen to
    end."""
    if revived_from == 'timeout':
        # ARTEX starts a new budget when it revives a timed-out task.
        run.running_since = run.paused_since = run.limit_paused_at = None
        run.paused_seconds = 0
    elif ended_at is not None and run.running_since is not None:
        # Otherwise the budget carries on: the time it sat ended is not running time, and an earlier board pause
        # does not cover this new life.
        run.paused_seconds += _held(min(run.paused_since or ended_at, ended_at), now)
        run.paused_since = run.limit_paused_at = None
    if run.running_since is None:
        if task.get('status') == 'running' and not task.get('queued'):
            run.running_since = now
    elif is_paused(task):
        run.paused_since = run.paused_since or now
    elif run.paused_since:
        run.paused_seconds += _held(run.paused_since, now)
        run.paused_since = None


def note_control(task_id, action, now=None):
    """Move the clock of the task's active run at the moment the board pauses or resumes it."""
    now = now or timezone.now()
    runs = Run.objects.filter(task_id=task_id, state=Run.State.ACTIVE).exclude(running_since=None)
    if action == 'pause':
        runs.filter(paused_since=None).update(paused_since=now)
        return
    for r in runs.exclude(paused_since=None):
        r.paused_seconds += _held(r.paused_since, now)
        r.paused_since = None
        r.save(update_fields=['paused_seconds', 'paused_since'])


def limit_seconds(run):
    base = (run.request or {}).get('timeout_seconds')
    return (base if type(base) is int and base > 0 else 0) + run.extra_seconds


def deadline(run):
    """When the limit runs out if the task keeps running; None before it runs and while it is paused."""
    if run.running_since is None or run.paused_since is not None:
        return None
    return run.running_since + dt.timedelta(seconds=limit_seconds(run) + run.paused_seconds)


def overdue(run, now):
    end = deadline(run)
    return run.state == Run.State.ACTIVE and end is not None and now >= end + GRACE


def enforce(w, run, now):
    """Pause an overdue task once; True when the board paused it."""
    if run.limit_paused_at or not overdue(run, now):
        return False
    task = w.client.get_task(run.task_id)
    if is_terminal(task):
        return False
    if is_paused(task):
        # Paused in ARTEX since the last sync: its clock stops now, and there is nothing to pause.
        Run.objects.filter(pk=run.pk, paused_since=None).update(paused_since=now)
        return False
    # Marked first: a pause whose outcome is unknown may have taken effect, and must not be sent again after an
    # operator resumes the task. Only a pause that certainly did not happen is unmarked.
    Run.objects.filter(pk=run.pk).update(limit_paused_at=now)
    try:
        w.log.do('task.pause', run.task_id, {'reason': 'board time limit', 'limit_seconds': limit_seconds(run)},
                 lambda: w.client.control(run.task_id, 'pause'))
    except Exception as exc:
        if not_sent(exc):
            Run.objects.filter(pk=run.pk).update(limit_paused_at=None)
            raise
        Run.objects.filter(pk=run.pk, paused_since=None).update(paused_since=now)
        if isinstance(exc, OutcomeNotLogged):
            return True
        raise
    Run.objects.filter(pk=run.pk, paused_since=None).update(paused_since=now)
    return True


def not_sent(exc):
    """Whether a failed control call certainly left the task as it was."""
    if isinstance(exc, AuditError):
        return not isinstance(exc, OutcomeNotLogged)  # the attempt was not recorded, so nothing was sent
    return isinstance(exc, VersionNotAllowed) or definite(exc)
