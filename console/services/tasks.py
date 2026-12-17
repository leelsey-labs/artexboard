# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""ARTEX tasks as the console manages them. A task a board run owns stays inside that run's engagement: scope
rows and allow rules are checked against it, and the task cannot be renamed or deleted from here. For any other
task, a change that widens what the agents may reach goes through the guardrail flow instead."""

from artex.client import ArtexError, valid_operator_message
from core.text import has_control
from engagements.enforce import resumable
from engagements.policy import OutOfBounds, check
from runs.models import Run

from ..gate import ident, read, weaken, write

MAX_TEXT = 4000
MAX_NAME = 200
MAX_BATCH = 100  # ARTEX's own limit for control, category and archive batches
CONTROL = ('pause', 'resume', 'resume_planning')
BATCH_CONTROL = ('pause', 'resume')  # what ARTEX's batch endpoint accepts
INTENT_ACTIONS = ('pause', 'resume', 'cancel')
CONSTRAINT_KINDS = ('allow', 'deny')
SCOPE_KINDS = ('root_domain', 'subdomain', 'ip', 'cidr', 'keyword')
RULE_KINDS = ('exact_domain', 'exact_ip', 'exact_url', 'domain_suffix', 'fuzzy_domain', 'fuzzy_ip', 'fuzzy_url',
              'cidr')
DELETE_OPTIONS = ('delete_assets', 'delete_traffic', 'delete_files', 'delete_findings', 'delete_llm_records')


def text(value, what, limit=MAX_TEXT, required=True, multiline=False):
    value = (value or '').strip()
    if required and not value:
        raise ArtexError(f'{what} is required')
    if len(value) > limit or has_control(value, allow='\n\t' if multiline else ''):
        raise ArtexError(f'{what} must be at most {limit} characters, without control characters')
    return value


def ids(values, limit=MAX_BATCH):
    out = [ident(v) for v in values]
    if not out:
        raise ArtexError('choose at least one')
    if len(out) > limit:
        raise ArtexError(f'at most {limit} at a time')
    return out


def owner(task_id):
    return Run.objects.filter(task_id=str(task_id)).order_by('-created_at').first()


def _live(task_id):
    """Refuse to set a run's task working again outside its engagement's window, as the run pages do."""
    if why := resumable(ident(task_id)):
        raise ArtexError(f'task {task_id} stays paused: {why}')


def _evidence(task_id, what):
    if run := owner(ident(task_id)):
        raise ArtexError(f'task {task_id} belongs to run {run.key}, whose evidence {what} would delete')


def _seg(task_id, *rest):
    return ['tasks', ident(task_id), *rest]


# Reading.

def tasks(company=None, client=None):
    r = read(lambda c: c.call('GET', ['tasks'], {'company': company}), client)
    return r.get('tasks') or [] if isinstance(r, dict) else []


def task(task_id, client=None):
    return read(lambda c: c.call('GET', _seg(task_id)), client)


def part(task_id, name, key=None, query=None, client=None):
    """GET /tasks/<id>/<name>; key picks the list out of the reply."""
    r = read(lambda c: c.call('GET', _seg(task_id, *name.split('/')), query), client)
    return (r.get(key) or [] if isinstance(r, dict) else []) if key else r


def intents(task_id, limit=100, client=None):
    r = read(lambda c: c.call('GET', ['exploration', 'intents'], {'task': ident(task_id), 'limit': limit}), client)
    return r.get('items') or [] if isinstance(r, dict) else []


def activity(task_id, since=0, intent=None, limit=200, client=None):
    q = {'task': ident(task_id), 'since': max(0, since), 'limit': limit, 'intent': intent and ident(intent)}
    r = read(lambda c: c.call('GET', ['exploration', 'activity'], q), client)
    return r if isinstance(r, dict) else {}


def categories(client=None):
    r = read(lambda c: c.call('GET', ['task-categories']), client)
    return r.get('categories') or [] if isinstance(r, dict) else []


def archives(q='', state='', page=1, client=None):
    return read(lambda c: c.call('GET', ['task-archives'], {'q': q, 'state': state, 'page': page, 'size': 50}),
                client)


# Task metadata and control.

def rename(actor, task_id, name, client=None):
    name = text(name, 'the name', MAX_NAME, required=True)
    if run := owner(task_id):
        raise ArtexError(f'task {task_id} belongs to run {run.key}; the board matches it by name, so it is not '
                         'renamed')
    return write(actor, 'task.rename', ident(task_id), {'name': name},
                 lambda c: c.call('PATCH', _seg(task_id), body={'name': name}), client)


def pin(actor, task_id, pinned, client=None):
    return write(actor, 'task.pin', ident(task_id), {'pinned': bool(pinned)},
                 lambda c: c.call('PATCH', _seg(task_id), body={'pinned': bool(pinned)}), client)


def quiet(actor, task_id, on, client=None):
    return write(actor, 'task.plan_quiet', ident(task_id), {'on': bool(on)},
                 lambda c: c.call('PATCH', _seg(task_id), body={'plan_quiet_mode': bool(on)}), client)


def guard(actor, task_id, *, turbo=None, target_gate=None, reason='', client=None):
    """Turbo off and the target gate on tighten a task; the reverse loosens it and needs a reason."""
    body = {k: v for k, v in (('turbo', turbo), ('target_gate', target_gate)) if v is not None}
    if not body:
        raise ArtexError('nothing to change')
    if body.get('turbo') is True or body.get('target_gate') is False:
        return weaken(actor, 'task.loosen', ident(task_id), reason, body,
                      lambda c: c.call('PATCH', _seg(task_id), body=body), client)
    return write(actor, 'task.tighten', ident(task_id), body,
                 lambda c: c.call('PATCH', _seg(task_id), body=body), client)


def clear_timeout(actor, task_id, reason, client=None):
    return weaken(actor, 'task.timeout.clear', ident(task_id), reason, {},
                  lambda c: c.call('DELETE', _seg(task_id, 'timeout')), client)


def control(actor, task_ids, action, client=None):
    if action not in CONTROL:
        raise ArtexError(f'unknown action {action!r}')
    task_ids = ids(task_ids)
    if action != 'pause':
        for t in task_ids:
            _live(t)
    if len(task_ids) == 1:
        return write(actor, f'task.{action}', task_ids[0], {},
                     lambda c: c.call('POST', _seg(task_ids[0], 'control'), body={'action': action}), client)
    if action not in BATCH_CONTROL:
        def each(c):
            items = []
            for t in task_ids:
                try:
                    c.call('POST', _seg(t, 'control'), body={'action': action})
                    items.append({'id': t})
                except ArtexError as exc:
                    items.append({'id': t, 'error': str(exc)})
            return {'items': items}
        return write(actor, f'task.batch.{action}', ','.join(task_ids), {'count': len(task_ids)}, each, client)
    return write(actor, f'task.batch.{action}', ','.join(task_ids), {'count': len(task_ids)},
                 lambda c: c.call('POST', ['tasks', 'control', 'batch'],
                                  body={'task_ids': task_ids, 'action': action}), client)


def batch_errors(result):
    """'id: error' for each item a batch reply says failed; ARTEX answers 200 even when some do."""
    out = []
    for key in ('items', 'results'):
        for item in (result or {}).get(key) or [] if isinstance(result, dict) else []:
            if isinstance(item, dict) and item.get('error'):
                out.append(f"{item.get('id') or item.get('task_id') or '?'}: {item.get('error')}")
    return out


def set_category(actor, task_ids, category_id, client=None):
    task_ids = ids(task_ids)
    cid = int(ident(category_id)) if category_id else None
    return write(actor, 'task.category', ','.join(task_ids), {'category': cid, 'count': len(task_ids)},
                 lambda c: c.call('POST', ['tasks', 'category', 'batch'],
                                  body={'task_ids': task_ids, 'category_id': cid}), client)


def archive(actor, task_ids, client=None):
    task_ids = ids(task_ids)
    return write(actor, 'task.archive', ','.join(task_ids), {'count': len(task_ids)},
                 lambda c: c.call('POST', ['tasks', 'archive', 'batch'], body={'task_ids': task_ids}), client)


def archive_action(actor, action, archive_ids, client=None):
    """restore or delete stored archives. The archive of a task a board run owns holds that run's evidence, so it
    is not deleted from here."""
    if action not in ('restore', 'delete'):
        raise ArtexError(f'unknown action {action!r}')
    numbers = [int(i) for i in ids(archive_ids)]
    if action == 'delete':
        for n in numbers:
            item = read(lambda c, n=n: c.call('GET', ['task-archives', str(n)]), client) or {}
            if run := owner(item.get('task_id')):
                raise ArtexError(f'archive {n} holds task {item.get("task_id")} of run {run.key}, whose evidence '
                                 'it keeps; it cannot be deleted from here')
    return write(actor, f'task.archive.{action}', ','.join(map(str, numbers)), {'count': len(numbers)},
                 lambda c: c.call('POST', ['task-archives', action, 'batch'], body={'archive_ids': numbers}), client)


def delete(actor, task_id, options, client=None):
    if run := owner(task_id):
        raise ArtexError(f'task {task_id} belongs to run {run.key}, whose evidence it holds; archive it instead')
    body = {k: bool(options.get(k)) for k in DELETE_OPTIONS}
    return write(actor, 'task.delete', ident(task_id), body,
                 lambda c: c.call('DELETE', _seg(task_id), body=body), client)


def extend(actor, task_id, seconds, client=None):
    return write(actor, 'task.extend', ident(task_id), {'seconds': seconds},
                 lambda c: c.extend(ident(task_id), seconds), client)


def set_llm(actor, task_id, profile_ids, active=None, rotate=None, client=None):
    body = {'llm_profile_ids': [int(ident(i)) for i in profile_ids]}
    if active:
        body['active_llm_profile_id'] = int(ident(active))
    if rotate is not None:
        body['llm_rotate'] = bool(rotate)
    return write(actor, 'task.llm', ident(task_id), body,
                 lambda c: c.call('PUT', _seg(task_id, 'llm'), body=body), client)


# Categories.

def category(actor, name, category_id=None, delete_it=False, client=None):
    if delete_it:
        return write(actor, 'task_category.delete', ident(category_id), {},
                     lambda c: c.call('DELETE', ['task-categories', ident(category_id)]), client)
    name = text(name, 'the name', 80)
    if category_id:
        return write(actor, 'task_category.rename', ident(category_id), {'name': name},
                     lambda c: c.call('PATCH', ['task-categories', ident(category_id)], body={'name': name}), client)
    return write(actor, 'task_category.create', name, {},
                 lambda c: c.call('POST', ['task-categories'], body={'name': name}), client)


# Goals, constraints, scope and task intercept rules.

def add_goal(actor, task_id, goal, client=None):
    goal = text(goal, 'the goal', multiline=True)
    _live(task_id)
    return write(actor, 'task.goal.add', ident(task_id), {'text': goal},
                 lambda c: c.call('POST', _seg(task_id, 'goals'), body={'text': goal}), client)


def edit_goal(actor, task_id, goal_id, goal, client=None):
    goal = text(goal, 'the goal', multiline=True)
    _live(task_id)
    return write(actor, 'task.goal.edit', ident(task_id), {'goal': ident(goal_id), 'text': goal},
                 lambda c: c.call('PATCH', _seg(task_id, 'goals', goal_id), body={'text': goal}), client)


def waive_goal(actor, task_id, goal_id, reason, client=None):
    _live(task_id)
    return write(actor, 'task.goal.waive', ident(task_id), {'goal': ident(goal_id), 'reason': reason},
                 lambda c: c.waive_goal(ident(task_id), ident(goal_id), reason), client)


def delete_goal(actor, task_id, goal_id, client=None):
    return write(actor, 'task.goal.delete', ident(task_id), {'goal': ident(goal_id)},
                 lambda c: c.call('DELETE', _seg(task_id, 'goals', goal_id)), client)


def constraint(actor, task_id, kind, rule, constraint_id=None, client=None):
    if kind not in CONSTRAINT_KINDS:
        raise ArtexError('a constraint is allow or deny')
    body = {'kind': kind, 'text': text(rule, 'the constraint', multiline=True)}
    if constraint_id:
        return write(actor, 'task.constraint.edit', ident(task_id), {**body, 'constraint': ident(constraint_id)},
                     lambda c: c.call('PATCH', _seg(task_id, 'constraints', constraint_id), body=body), client)
    return write(actor, 'task.constraint.add', ident(task_id), body,
                 lambda c: c.call('POST', _seg(task_id, 'constraints'), body=body), client)


def delete_constraint(actor, task_id, constraint_id, client=None):
    return write(actor, 'task.constraint.delete', ident(task_id), {'constraint': ident(constraint_id)},
                 lambda c: c.call('DELETE', _seg(task_id, 'constraints', constraint_id)), client)


def _widen(actor, task_id, action, detail, scope_rows, rules, reason, fn, client):
    """A change that lets the agents reach more. Inside a run's engagement it is an ordinary change; for a task no
    run owns it is a guardrail change with a reason."""
    run = owner(task_id)
    if run is not None:
        try:
            check(run.engagement, run.base_url, run.hosts or [], scope_rows, rules)
        except OutOfBounds as exc:
            raise ArtexError(str(exc)) from None
        return write(actor, action, ident(task_id), {**detail, 'run': run.key}, fn, client)
    return weaken(actor, action, ident(task_id), reason, detail, fn, client)


def add_scope(actor, task_id, kind, value, note='', reason='', client=None):
    if kind not in SCOPE_KINDS:
        raise ArtexError(f'unknown scope kind {kind!r}')
    body = {'kind': kind, 'value': text(value, 'the value', 500)}
    if note := text(note, 'the note', 500, required=False):
        body['reason'] = note
    return _widen(actor, task_id, 'task.scope.add', body, [body], [], reason,
                  lambda c: c.call('POST', _seg(task_id, 'scope'), body=body), client)


def delete_scope(actor, task_id, scope_id, client=None):
    return write(actor, 'task.scope.delete', ident(task_id), {'scope': ident(scope_id)},
                 lambda c: c.call('DELETE', _seg(task_id, 'scope', scope_id)), client)


def rule(actor, task_id, action, kind, pattern, note='', enabled=True, rule_id=None, reason='', client=None):
    if action not in ('block', 'allow') or kind not in RULE_KINDS:
        raise ArtexError('a rule blocks or allows one of the known kinds')
    body = {'action': action, 'kind': kind, 'pattern': text(pattern, 'the pattern', 500),
            'note': text(note, 'the note', 500, required=False), 'enabled': bool(enabled)}
    segs = _seg(task_id, 'intercept-rules', *([rule_id] if rule_id else []))
    method = 'PUT' if rule_id else 'POST'
    if action == 'allow' and enabled:
        return _widen(actor, task_id, 'task.rule.allow', body, [], [body], reason,
                      lambda c: c.call(method, segs, body=body), client)
    return write(actor, 'task.rule.save', ident(task_id), body, lambda c: c.call(method, segs, body=body), client)


def delete_rule(actor, task_id, rule_id, reason, client=None):
    """A block rule keeps the agents from a target, and enabled allow rules hold them to a list, so deleting
    either lets them reach more: always a guardrail change."""
    return weaken(actor, 'task.rule.delete', ident(task_id), reason, {'rule': ident(rule_id)},
                  lambda c: c.call('DELETE', _seg(task_id, 'intercept-rules', rule_id)), client)


# Intents and the main agent.

def intent_control(actor, task_id, intent_id, action, reason='', hard=False, client=None):
    if action not in INTENT_ACTIONS:
        raise ArtexError(f'unknown action {action!r}')
    body = {'action': action}
    if action == 'resume':
        _live(task_id)
    if action == 'cancel':
        if hard:
            _evidence(task_id, 'a hard cancel')
        body.update(reason=text(reason, 'a reason', 500), mode='hard' if hard else 'soft')
    return write(actor, f'intent.{action}', ident(task_id), {**body, 'intent': ident(intent_id)},
                 lambda c: c.call('POST', _seg(task_id, 'intents', intent_id, 'control'), body=body), client)


def rerun(actor, task_id, intent_id=None, client=None):
    _live(task_id)
    segs = _seg(task_id, 'intents', intent_id, 'rerun') if intent_id else _seg(task_id, 'intents', 'rerun-blocked')
    return write(actor, 'intent.rerun', ident(task_id), {'intent': intent_id and ident(intent_id) or 'blocked'},
                 lambda c: c.call('POST', segs), client)


def message_intent(actor, task_id, intent_id, message, request_id, client=None):
    message = valid_operator_message(message)
    return write(actor, 'intent.message', ident(task_id), {'intent': ident(intent_id), 'message': message},
                 lambda c: c.answer_operator(ident(task_id), ident(intent_id), message, request_id), client)


def chat(actor, task_id, message, client=None):
    message = text(message, 'the message', 20000, multiline=True)
    return write(actor, 'task.chat', ident(task_id), {'message': message[:MAX_TEXT]},
                 lambda c: c.call('POST', ['chat'], {'task': ident(task_id)},
                                  body={'message': message, 'attachments': []}), client)


def stop_chat(actor, task_id, client=None):
    return write(actor, 'task.chat.stop', ident(task_id), {},
                 lambda c: c.call('POST', _seg(task_id, 'chat', 'stop')), client)
