# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Submits runs to ARTEX exactly once. A run is recorded before its task is created, so a reply lost to a timeout or
a crash is reconciled by looking the task up by its unique name instead of creating a second one."""

import secrets

from artex.client import APIError, ArtexError, UnsafeTask, definite, guard_issues, valid_id
from audit.log import AuditError
from engagements import policy

from ..models import CheckProfile, Run
from ..profiles import render, valid_engagement
from .errors import InvalidInput, ServiceError, UnknownOutcome
from .lease import leased
from .session import writer

_FAILURES = (ArtexError, AuditError, ServiceError, OSError)


def new_run_key():
    return secrets.token_hex(8)


def resolve_profile(profile):
    """A CheckProfile, or the newest version of the profile with this slug."""
    if isinstance(profile, CheckProfile):
        return profile
    p = CheckProfile.objects.filter(slug=str(profile)).order_by('-version').first()
    if p is None:
        raise InvalidInput(f'no check profile {profile!r}')
    return p


def start_run(actor, profile, base_url, hosts=(), root_domain='', engagement='', *, run_key=None, schedule=None,
              client=None, session=None):
    """Render a profile for a target, record the run and submit it. With run_key (a schedule slot, or the key a
    start form was given), a run already recorded under that key is submitted again instead of being created
    twice."""
    profile = resolve_profile(profile)
    key = run_key or new_run_key()
    try:
        hosts, request, scope = render(profile, key, base_url, hosts, root_domain, engagement)
    except ValueError as exc:
        raise InvalidInput(str(exc)) from None
    if not valid_engagement(engagement):
        raise InvalidInput("a run needs an engagement id (letters, digits, '.', '_' or '-'), so results stay with "
                           'one customer')
    known = Run.objects.filter(key=key).exists()
    if not known:
        try:
            policy.check(engagement, base_url, hosts, scope, request.get('intercept_rules') or [])
        except policy.OutOfBounds as exc:
            raise InvalidInput(str(exc)) from None
    w = session or writer(actor, client)
    if profile.llm_profiles and not known:
        request['llm_profile_ids'] = llm_ids(w.client, profile.llm_profiles)
    Run.objects.get_or_create(key=key, defaults={
        'profile': profile, 'schedule': schedule, 'base_url': base_url, 'hosts': hosts, 'root_domain': root_domain,
        'engagement': engagement, 'request': request, 'started_by': actor, 'state': Run.State.SUBMITTING,
        'scope': [{'kind': s['kind'], 'value': s['value'], 'reason': s['reason'], 'added': False, 'item_id': None,
                   'error': ''} for s in scope],
    })
    return submit(actor, key, session=w)


def llm_ids(client, names):
    """ARTEX ids for LLM profile names, in order. A name ARTEX does not have stops the run before it starts."""
    ids = {p.get('name'): str(p.get('id') or '') for p in client.llm_profiles()}
    for n in names:
        if not valid_id(ids.get(n, '')):
            raise InvalidInput(f'ARTEX has no LLM profile named {n!r}; change the check profile or add it under '
                               'LLM profiles')
    return [int(ids[n]) for n in names]


def needs_submit(run):
    """Whether submission or scope registration has not finished."""
    if run.state == Run.State.SUBMITTING:
        return True
    return run.state == Run.State.ACTIVE and any(not s.get('added') for s in run.scope)


def submit(actor, ref, *, client=None, session=None):
    """Create the run's task if that has not happened yet and register any scope rows still missing. Safe to call
    again after any failure. Raises ServiceError (or an ARTEX/audit error) with .run set."""
    w = session or writer(actor, client)
    with leased(ref) as (run, lease):
        try:
            if run.state == Run.State.SUBMIT_FAILED:
                raise ServiceError(f'run {run.key} was refused by ARTEX ({run.last_error}); start a new run')
            if run.state == Run.State.SUBMITTING:
                try:
                    policy.check_run(run)
                except policy.OutOfBounds as exc:
                    raise ServiceError(f'run {run.key} cannot be submitted: {exc}') from None
                lease.renew()
                _submit_task(w, run)
            if run.state == Run.State.ACTIVE:
                _add_scope(w, run, lease)
        except _FAILURES as exc:
            exc.run = run
            raise
    return run


def _submit_task(w, run):
    name = run.request.get('name') or ''
    task = find_task(w.client, name)
    if task:
        return _adopt(w, run, task)
    detail = {'run_key': run.key, 'profile': run.profile.slug, 'profile_version': run.profile.version,
              'engagement': run.engagement, 'name': name}
    try:
        task = w.log.do('task.create', '', detail, lambda: w.client.create_task(run.request),
                        outcome=lambda t: {'run_key': run.key, 'task_id': t.get('id') if isinstance(t, dict) else ''})
    except _FAILURES as exc:
        if refused(exc):
            run.state, run.last_error = Run.State.SUBMIT_FAILED, str(exc)
            run.save(update_fields=['state', 'last_error', 'updated_at'])
            raise
        # The request may have reached ARTEX: look again before giving up.
        try:
            task = find_task(w.client, name)
        except _FAILURES:
            task = None
        if task:
            return _adopt(w, run, task)
        run.last_error = f'task creation outcome unknown: {exc}'
        run.save(update_fields=['last_error', 'updated_at'])
        raise UnknownOutcome(f'task creation outcome unknown; submit run {run.key} again to reconcile: {exc}') \
            from exc
    _mark_active(w, run, task)


def refused(exc):
    """Whether ARTEX certainly rejected the task for good. A busy or not-yet-ready server (429, 503) is retried on
    the next submit."""
    if isinstance(exc, UnsafeTask):
        return True
    return isinstance(exc, APIError) and not exc.retryable and definite(exc)


def _adopt(w, run, task):
    if issues := guard_issues(task):
        raise ServiceError(f'task {task.get("id")} carries the name of run {run.key} but in ARTEX '
                           f'{"; ".join(issues)}; refusing to adopt it')
    w.log.do('task.adopt', task.get('id'), {'run_key': run.key, 'name': run.request.get('name')}, lambda: None)
    _mark_active(w, run, task)


def _mark_active(w, run, task):
    task_id = str(task.get('id') or '')
    if not valid_id(task_id):
        raise ServiceError(f'ARTEX returned an invalid task id for run {run.key}')
    run.task_id, run.state, run.artex_version, run.last_error = task_id, Run.State.ACTIVE, w.version, ''
    run.live = {**(run.live or {}), 'status': task.get('status') or ''}
    run.save(update_fields=['task_id', 'state', 'artex_version', 'last_error', 'live', 'updated_at'])


def find_task(client, name):
    """The task with exactly this name, or None. Run names carry the run key, so more than one match means
    someone reused a name by hand."""
    hits = [t for t in client.list_tasks() if t.get('name') == name]
    if len(hits) > 1:
        ids = ', '.join(str(t.get('id')) for t in hits)
        raise ServiceError(f'tasks {ids} all carry the name {name!r}; resolve this in ARTEX first')
    return hits[0] if hits else None


def _add_scope(w, run, lease):
    """Register missing scope rows. ARTEX upserts operator scope, so retrying a row whose reply was lost does not
    duplicate it."""
    errs = []
    for row in run.scope:
        if row.get('added'):
            continue
        kind, value = row.get('kind'), row.get('value')
        lease.renew()
        try:
            item = w.log.do('task.scope.add', run.task_id, {'run_key': run.key, 'kind': kind, 'value': value},
                            lambda: w.client.add_scope(run.task_id, kind, value, row.get('reason') or ''))
            row.update(added=True, item_id=item.get('id'), error='')
        except _FAILURES as exc:
            row['error'] = str(exc)
            errs.append(f'scope {kind} {value}: {exc}')
        run.save(update_fields=['scope', 'updated_at'])
    if errs:
        raise ServiceError(f'task {run.task_id} is running but egress stays closed for {len(errs)} scope row(s); '
                           f'submit run {run.key} again to retry: ' + '; '.join(errs))
