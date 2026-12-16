# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The front page: everything that waits on a person, ordered by urgency, then runs in flight and system health.
Read from the database only, so the page stays fast when ARTEX is slow or down."""

import datetime as dt

from django.db.models import Count, Q
from django.urls import reverse
from django.utils import timezone

from artex.client import OPERATOR_PREFIX
from audit.log import AuditError, read_tail
from core.text import line

from .models import Question, Run
from .services.ingest import guard_text
from .services.limit import describe, limit_seconds, overdue

ACTIVE = (Run.State.SUBMITTING, Run.State.ACTIVE, Run.State.FINISHED)
STALE_TICK = dt.timedelta(minutes=5)
MAX_RUNS = 50
AUDIT_ROWS = 12


def question_text(text, limit=0):
    text = (text or '').strip()
    if text.startswith(OPERATOR_PREFIX):
        text = text[len(OPERATOR_PREFIX):].strip()
    return line(text, limit)


def _run_url(r):
    return reverse('runs:detail', args=[r.pk])


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0


def queue(runs, questions, now=None):
    """Things a person must act on, most urgent first: broken guardrails and time limits, unresolved submissions,
    held tool calls, questions, then runs ready to report. Each item has a key that stays the same while it waits,
    and a level that rises when more of it waits (held tool calls), so notifications can tell what is new."""
    now = now or timezone.now()
    red, amber, quiet = [], [], []
    for r in runs:
        live = r.live or {}
        where = f'Run {r.key} for {r.engagement}'
        if live.get('synced_at') and not live.get('guards_ok', True):
            red.append({'key': f'guard:{r.pk}', 'kind': 'Guardrail broken', 'tone': 'red', 'url': _run_url(r),
                        'action': 'Open run',
                        'text': f'ARTEX reports for this task: {guard_text(live)}. Fix it in ARTEX, or stop the task.',
                        'meta': f'{where}, task {r.task_id}'})
        if r.state == Run.State.ACTIVE and (r.limit_paused_at or overdue(r, now)):
            limit = describe(limit_seconds(r))
            if r.limit_paused_at is None:
                step, kind = 'unpaused', 'Time limit passed'
                text = (f"The task is past the board's time limit of {limit} and the board has not paused it: check "
                        'that the daemon runs and writes are allowed.')
            elif r.paused_since is None:
                step, kind = 'resumed', 'Time limit passed'
                text = (f'The board paused the task at its time limit of {limit}, and someone resumed it. Stop it '
                        'once it has what it needs, or extend the limit.')
            else:
                step, kind = 'paused', 'Time limit reached'
                text = (f"The task ran past the board's time limit of {limit}, so the board paused it. Stop it, or "
                        'extend the limit and resume it.')
            red.append({'key': f'limit-{step}:{r.pk}', 'kind': kind, 'tone': 'red', 'url': _run_url(r),
                        'action': 'Open run', 'text': text,
                        'meta': f'{where}, task {r.task_id}', 'since': r.limit_paused_at})
        if r.state == Run.State.SUBMITTING and r.last_error:
            red.append({'key': f'submit:{r.pk}', 'kind': 'Submission unresolved', 'tone': 'red', 'url': _run_url(r),
                        'action': 'Open run',
                        'text': line(r.last_error, 240), 'meta': where})
        held = _int(live.get('pending_approvals'))
        if held:
            amber.append({'key': f'approval:{r.pk}', 'level': held, 'kind': 'Approval',
                          'sub': f'{held} tool call{"s" if held != 1 else ""} held',
                          'url': _run_url(r) + '#held', 'action': 'Review',
                          'text': (f'ARTEX is holding {held} tool calls until someone allows or denies them.'
                                   if held != 1 else 'ARTEX is holding a tool call until someone allows or denies it.'),
                          'meta': f'{where}, task {r.task_id}', 'since': live.get('synced_at')})
    for q in questions:
        amber.append({'key': f'question:{q.pk}', 'kind': 'Question', 'since': q.ts or None, 'tone': '',
                      'url': reverse('runs:answer', args=[q.pk]), 'action': 'Answer',
                      'text': question_text(q.text, 280),
                      'meta': f'Run {q.run.key} for {q.run.engagement}, intent {q.intent_id}'})
    for r in Run.objects.filter(state=Run.State.INGESTED).annotate(
            n=Count('findings', filter=Q(findings__exclude=False))).order_by('-ingested_at')[:10]:
        quiet.append({'key': f'report:{r.pk}', 'kind': 'Ready to report', 'tone': 'quiet', 'url': _run_url(r),
                      'action': 'Open run',
                      'text': f'Collection finished with {r.n} finding{"s" if r.n != 1 else ""} to triage and '
                              'publish.', 'meta': f'Run {r.key} for {r.engagement}', 'since': r.ingested_at})
    return red + amber + quiet


def _audit():
    """Newest actions; an attempt is shown only while it has no recorded outcome."""
    try:
        entries = read_tail(AUDIT_ROWS * 3)
    except (AuditError, OSError) as exc:
        return [], line(str(exc), 200)
    rows, settled = [], set()
    for e in entries:
        if str(e.get('action', '')).startswith('auth.'):
            continue  # sign-ins have their own page, and refused ones would crowd out control actions
        key = (e.get('actor'), e.get('action'), e.get('target'))
        if e.get('phase') == 'attempt':
            if key in settled:
                settled.discard(key)
                continue
        else:
            settled.add(key)
        rows.append({'time': e.get('time'), 'actor': line(str(e.get('actor') or ''), 64),
                     'action': line(str(e.get('action') or ''), 48), 'phase': line(str(e.get('phase') or ''), 16),
                     'target': line(str(e.get('target') or ''), 40), 'error': line(str(e.get('error') or ''), 160)})
    return rows[:AUDIT_ROWS], ''


def _active():
    runs = list(Run.objects.filter(state__in=ACTIVE).select_related('profile').order_by('-created_at')[:MAX_RUNS])
    questions = list(Question.objects.filter(run__state__in=ACTIVE, answered=False, resumed=False)
                     .select_related('run').order_by('-seq')[:20])
    return runs, questions


def waiting(now=None):
    """The queue alone, for notifications."""
    return queue(*_active(), now or timezone.now())


def overview(now=None):
    from scheduler.metrics import daemon_state

    now = now or timezone.now()
    runs, questions = _active()
    gate_ok, last_tick, sync_errors = daemon_state()
    tick = dt.datetime.fromtimestamp(last_tick, dt.UTC) if last_tick else None
    audit, audit_error = _audit()
    return {
        'queue': queue(runs, questions, now),
        'runs': [{'run': r, 'live': r.live or {}, 'host': (r.hosts or [''])[0],
                  'approvals': _int((r.live or {}).get('pending_approvals')),
                  'questions': _int((r.live or {}).get('open_questions'))} for r in runs],
        'refused': Run.objects.filter(state=Run.State.SUBMIT_FAILED).count(),
        'daemon': {'gate_ok': gate_ok, 'last_tick': tick, 'stale': tick is None or now - tick > STALE_TICK,
                   'sync_errors': sync_errors},
        'audit': audit,
        'audit_error': audit_error,
    }
