# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The board's token budget. ARTEX has no spending limit of its own, so the daemon pauses a task once its run has
used the budget its check profile set (plus what was added here). It pauses once: resuming is an operator's audited
choice, and the run stays listed until it ends or its budget is raised."""

from django.db.models import F

from artex.client import is_terminal
from audit.log import OutcomeNotLogged

from ..models import Run
from .errors import InvalidInput
from .ingest import tokens_used
from .limit import is_paused, not_sent
from .session import writer

MAX_ADD = 10**10


def budget(run):
    base = run.profile.token_budget
    return base + run.extra_tokens if base else 0


def used(run):
    return tokens_used(run.live)


def over(run):
    b = budget(run)
    return run.state == Run.State.ACTIVE and b > 0 and used(run) >= b


def enforce(w, run, now):
    if run.budget_paused_at or not over(run):
        return False
    task = w.client.get_task(run.task_id)
    if is_terminal(task) or is_paused(task):
        return False
    Run.objects.filter(pk=run.pk).update(budget_paused_at=now)
    try:
        w.log.do('task.pause', run.task_id, {'reason': 'board token budget', 'budget': budget(run),
                                             'used': used(run)}, lambda: w.client.control(run.task_id, 'pause'))
    except Exception as exc:
        if not_sent(exc):
            Run.objects.filter(pk=run.pk).update(budget_paused_at=None)
            raise
        if isinstance(exc, OutcomeNotLogged):
            return True
        raise
    return True


def add(actor, run, tokens):
    """Raise a run's budget; a pause for the old budget no longer applies."""
    if isinstance(tokens, bool) or not isinstance(tokens, int) or not 1 <= tokens <= MAX_ADD:
        raise InvalidInput(f'tokens must be 1-{MAX_ADD}')
    if not run.profile.token_budget:
        raise InvalidInput(f'run {run.key} has no token budget')
    from audit.log import Log
    Log(actor).do('run.budget.add', run.key, {'tokens': tokens, 'budget': budget(run) + tokens},
                  lambda: Run.objects.filter(pk=run.pk).update(extra_tokens=F('extra_tokens') + tokens,
                                                               budget_paused_at=None))


__all__ = ['add', 'budget', 'enforce', 'over', 'used', 'writer']
