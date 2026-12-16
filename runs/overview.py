# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The front page: everything that waits on a person, ordered by urgency, then runs in flight and system health.
Read from the database only, so the page stays fast when ARTEX is slow or down."""

import datetime as dt
import zoneinfo

from django.db.models import Count, OuterRef, Q, Subquery
from django.urls import reverse
from django.utils import timezone

from artex.client import OPERATOR_PREFIX
from audit.log import AuditError, read_tail
from core.text import line

from .models import Question, Run
from .services.ingest import guard_text
from .services import budget
from .services.limit import describe, limit_seconds, overdue

ACTIVE = (Run.State.SUBMITTING, Run.State.ACTIVE, Run.State.FINISHED)
STALE_TICK = dt.timedelta(minutes=5)
GATE_GRACE = dt.timedelta(minutes=5)  # an ARTEX restart is not worth an email
INGEST_GRACE = dt.timedelta(minutes=30)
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


def _ts(v):
    return dt.datetime.fromtimestamp(v, dt.UTC) if v else None


def daemon_status(now):
    from scheduler.metrics import daemon_state

    st = daemon_state()
    tick = _ts(st['last_tick'])
    return {**st, 'last_tick': tick, 'gate_since': _ts(st['gate_since']),
            'stale': tick is None or now - tick > STALE_TICK}


def _system(d, now):
    """The daemon and its writes to ARTEX: while either is down, nothing else on the list moves by itself. A stopped
    daemon is not emailed, as the daemon sends the emails; its service does that (deploy/systemd)."""
    if d['stale']:
        return [{'key': 'daemon', 'email': False, 'kind': 'Daemon not running', 'tone': 'red', 'since': d['last_tick'],
                 'text': ('Until it runs, runs are not synced, time limits are not kept, schedules do not start and '
                          'nobody is emailed. Start it with manage.py daemon, or check its service.'),
                 'meta': 'Its log says why it stopped.'}]
    if not d['gate_ok'] and d['gate_since'] and now - d['gate_since'] >= GATE_GRACE:
        return [{'key': f'gate:{int(d["gate_since"].timestamp())}', 'kind': 'Writes to ARTEX paused', 'tone': 'red',
                 'url': reverse('artex:connection'), 'action': 'Open ARTEX', 'since': d['gate_since'],
                 'text': (f'The daemon cannot write to ARTEX: {d["gate_error"]}. Until it can, schedules do not '
                          'start, submissions are not finished and time limits are not kept.'),
                 'meta': 'Check the ARTEX connection page and the daemon log.'}]
    return []


def _local(t, tz):
    try:
        t = t.astimezone(zoneinfo.ZoneInfo(tz))
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        pass
    return f'{t:%Y-%m-%d %H:%M %Z}'


def _schedules():
    """Enabled schedules whose newest run ARTEX refused, or whose last slot made no run. Each clears itself when the
    next slot starts a run. A refused run started by hand is not listed: its starter saw the refusal."""
    from scheduler.models import Schedule

    newest = Run.objects.filter(schedule=OuterRef('pk')).order_by('-created_at').values('pk')[:1]
    schedules = list(Schedule.objects.filter(enabled=True).annotate(newest=Subquery(newest)))
    refused = {r.pk: r for r in Run.objects.filter(pk__in=[s.newest for s in schedules if s.newest],
                                                   state=Run.State.SUBMIT_FAILED)}
    red, amber = [], []
    for s in schedules:
        where = f'Schedule {s.slug} for {s.engagement}'
        if r := refused.get(s.newest):
            red.append({'key': f'refused:{r.pk}', 'kind': 'Run refused', 'tone': 'red', 'url': _run_url(r),
                        'action': 'Open run', 'since': r.created_at, 'meta': f'{where}, run {r.key}',
                        'text': (f'ARTEX refused the run this schedule started: {line(r.last_error, 240)}. Fix the '
                                 'profile or the schedule before the next slot.')})
        if s.last_skip and s.last_slot:
            slot, urgent = _local(s.last_slot, s.timezone), s.last_skip in ('late', 'failed')
            if s.last_skip == 'failed':
                text = (f'The slot at {slot} could not start its run, so no run was made: a pinned LLM ARTEX no '
                        'longer has, ARTEX unreachable or a profile that does not render. The daemon log has the '
                        'reason. Fix it, then start a run by hand if this one is needed.')
            elif s.last_skip == 'late':
                text = (f'The slot at {slot} came too late, past the grace period, so no run was made: the daemon '
                        'was stopped or could not write to ARTEX. Start a run by hand if this one is needed.')
            else:
                text = (f'The slot at {slot} made no run, because the previous run of this schedule had not ended. '
                        'Stop that run if it is stuck, or space the schedule out.')
            (red if urgent else amber).append({
                'key': f'skip:{s.pk}:{int(s.last_slot.timestamp())}', 'kind': 'Slot skipped',
                'tone': 'red' if urgent else '', 'url': reverse('scheduler:list'), 'action': 'Open schedules',
                'since': s.last_slot, 'meta': where, 'text': text})
    return red, amber


def queue(runs, questions, now=None, daemon=None):
    """Things a person must act on, most urgent first: a stopped daemon or paused writes, broken guardrails and time
    limits, unresolved submissions, refused scheduled runs, uncollected results, held tool calls, questions, skipped
    slots, then runs ready to report. Each item has a key that stays the same while it waits, and a level that rises
    when more of it waits (held tool calls), so notifications can tell what is new."""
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
        if r.state == Run.State.ACTIVE and (r.budget_paused_at or budget.over(r)):
            b, u = budget.budget(r), budget.used(r)
            if r.budget_paused_at is None:
                step, text = 'unpaused', ('The run has used its token budget and the board has not paused it: check '
                                          'that the daemon runs and writes are allowed.')
            elif r.paused_since is None:
                step, text = 'resumed', 'The board paused the task at its token budget, and someone resumed it.'
            else:
                step, text = 'paused', 'The run used its token budget, so the board paused it. Stop it, or raise ' \
                                       'the budget and resume it.'
            red.append({'key': f'budget-{step}:{r.pk}', 'kind': 'Token budget used', 'tone': 'red',
                        'url': _run_url(r), 'action': 'Open run', 'since': r.budget_paused_at,
                        'text': f'{text} ({u:,} of {b:,} tokens.)', 'meta': f'{where}, task {r.task_id}'})
        if r.state == Run.State.ACTIVE and r.window_paused_at:
            resumed = r.paused_since is None
            red.append({'key': f'window-{"resumed" if resumed else "paused"}:{r.pk}', 'tone': 'red',
                        'kind': 'Engagement window over', 'url': _run_url(r), 'action': 'Open run',
                        'since': r.window_paused_at, 'meta': f'{where}, task {r.task_id}',
                        'text': ("The engagement's authorised window ended or it was closed, so the board paused the "
                                 'task' + (', and it is running again. Stop it now.' if resumed else
                                           '. Stop it, or reopen the window under Engagements and resume it.'))})
        if r.state == Run.State.SUBMITTING and r.last_error:
            red.append({'key': f'submit:{r.pk}', 'kind': 'Submission unresolved', 'tone': 'red', 'url': _run_url(r),
                        'action': 'Open run',
                        'text': line(r.last_error, 240), 'meta': where})
        if (r.state == Run.State.FINISHED and r.last_error and r.finished_at
                and now - r.finished_at >= INGEST_GRACE):
            amber.append({'key': f'ingest:{r.pk}', 'kind': 'Collection unfinished', 'tone': '', 'url': _run_url(r),
                          'action': 'Open run', 'since': r.finished_at, 'meta': f'{where}, task {r.task_id}',
                          'text': ('The task ended, but the board could not collect all of its results: '
                                   f'{line(r.last_error, 240)}. Sync it again once the cause is fixed.')})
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
            n=Count('findings', filter=Q(findings__exclude=False))).order_by('-ingested_at'):
        quiet.append({'key': f'report:{r.pk}', 'kind': 'Ready to report', 'tone': 'quiet', 'url': _run_url(r),
                      'action': 'Open run',
                      'text': f'Collection finished with {r.n} finding{"s" if r.n != 1 else ""} to triage and '
                              'publish.', 'meta': f'Run {r.key} for {r.engagement}', 'since': r.ingested_at})
    s_red, s_amber = _schedules()
    return (_system(daemon, now) if daemon else []) + red + s_red + amber + s_amber + quiet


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
    """Every run in flight and every open question, unbounded: an item cut from the queue would vanish from the
    page and be emailed again when it came back."""
    runs = list(Run.objects.filter(state__in=ACTIVE).select_related('profile').order_by('-created_at'))
    questions = list(Question.objects.filter(run__state__in=ACTIVE, answered=False, resumed=False)
                     .select_related('run').order_by('pk'))
    return runs, questions


def waiting(now=None):
    """The queue alone, for notifications."""
    now = now or timezone.now()
    return queue(*_active(), now, daemon_status(now))


def overview(now=None):
    now = now or timezone.now()
    runs, questions = _active()
    daemon = daemon_status(now)
    audit, audit_error = _audit()
    queued = queue(runs, questions, now, daemon)
    runs = runs[:MAX_RUNS]
    return {
        'queue': queued,
        'runs': [{'run': r, 'live': r.live or {}, 'host': (r.hosts or [''])[0],
                  'approvals': _int((r.live or {}).get('pending_approvals')),
                  'questions': _int((r.live or {}).get('open_questions'))} for r in runs],
        'refused': Run.objects.filter(state=Run.State.SUBMIT_FAILED).count(),
        'daemon': daemon,
        'audit': audit,
        'audit_error': audit_error,
    }
