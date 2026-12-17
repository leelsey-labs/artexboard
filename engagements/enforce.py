# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The daemon pauses a run still going when its engagement's window ends or the engagement is closed, once, as it
does at a run's time limit. Resuming it is refused until the window is open again."""

from artex.client import is_terminal
from audit.log import OutcomeNotLogged
from runs.models import Run
from runs.services.limit import is_paused, not_sent

from .models import Engagement
from .policy import window_problem


def problems(now):
    """{slug: why runs may not go on} for engagements whose runs must stop."""
    return {e.slug: p for e in Engagement.objects.all() if (p := window_problem(e, now))}


def blocked(task_id, now=None):
    """Why a run's task may not be resumed or sent to test again now, or ''. A finished run counts too: deepening
    or retesting one of its findings starts its task again."""
    slugs = Run.objects.filter(task_id=task_id).values_list('engagement', flat=True)
    for e in Engagement.objects.filter(slug__in=list(slugs)):
        if p := window_problem(e, now):
            return p
    return ''


def resumable(task_id, now=None):
    """blocked(), for an action that lets the task go on: when it may, its runs lose their window pause, so the
    window's next end or closing is enforced afresh."""
    why = blocked(task_id, now)
    if not why:
        Run.objects.filter(task_id=task_id).exclude(window_paused_at=None).update(window_paused_at=None)
    return why


def enforce(w, run, problem, now):
    """Pause the run's task once because of problem; True when the board paused it."""
    task = w.client.get_task(run.task_id)
    if is_terminal(task) or is_paused(task):
        return False
    Run.objects.filter(pk=run.pk).update(window_paused_at=now)
    try:
        w.log.do('task.pause', run.task_id, {'reason': problem, 'engagement': run.engagement},
                 lambda: w.client.control(run.task_id, 'pause'))
    except Exception as exc:
        if not_sent(exc):
            Run.objects.filter(pk=run.pk).update(window_paused_at=None)
            raise
        if isinstance(exc, OutcomeNotLogged):
            return True
        raise
    return True


def due(now):
    """(run, problem) for active runs the board has not paused for their engagement yet. A run whose engagement
    allows it again loses its window pause, so the next end or closing is enforced afresh."""
    found = problems(now)
    Run.objects.filter(state=Run.State.ACTIVE).exclude(window_paused_at=None).exclude(
        engagement__in=list(found)).update(window_paused_at=None)
    if not found:
        return []
    runs = Run.objects.filter(state=Run.State.ACTIVE, window_paused_at=None, engagement__in=list(found)).exclude(
        task_id='')
    return [(r, found[r.engagement]) for r in runs]
