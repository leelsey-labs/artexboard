# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Approval rules, the model judge, which tools need approval, and the target gate's exemptions. Each change
that lets something through without a person goes through the guardrail flow; the rest are ordinary changes."""

from artex.client import ArtexError

from ..gate import fields, ident, read, weaken, write

RULE_TARGETS = ('tool_name', 'tool_input')
RULE_TYPES = ('string', 'regex', 'argv')
RULE_ACTIONS = ('ask', 'deny', 'allow')
TIMEOUT_ACTIONS = ('deny', 'allow')
HISTORY_STATUS = ('pending', 'allowed', 'denied', 'timeout')
HISTORY_SOURCE = ('model', 'rule', 'target', 'unknown')
HISTORY_DECIDER = ('human', 'rule', 'model', 'system', 'turbo')


def _change(actor, action, target, detail, loosening, reason, fn, client):
    if loosening:
        return weaken(actor, action, target, reason, detail, fn, client)
    return write(actor, action, target, detail, fn, client)


# Reading.

def rules(client=None):
    return read(lambda c: c.call('GET', ['intercept', 'rules']), client).get('rules') or []


def asset_rules(client=None):
    return read(lambda c: c.call('GET', ['asset-intercept', 'rules']), client).get('rules') or []


def judge(client=None):
    return read(lambda c: c.call('GET', ['intercept', 'judge']), client)


def tool_config(client=None):
    return read(lambda c: c.call('GET', ['intercept', 'tool-config']), client).get('enabled_tools') or []


def exemptions(client=None):
    return read(lambda c: c.call('GET', ['target-gate', 'exemptions']), client)


def exemption_history(client=None):
    return read(lambda c: c.call('GET', ['target-gate', 'exemptions', 'history']), client).get('changes') or []


def posture(client=None):
    return read(lambda c: c.call('GET', ['target-gate', 'posture']), client)


def history(page=1, status='', source='', decided_by='', task_id='', client=None):
    q = {'page': page, 'size': 50, 'status': status if status in HISTORY_STATUS else '',
         'decision_source': source if source in HISTORY_SOURCE else '',
         'decided_by': decided_by if decided_by in HISTORY_DECIDER else ''}
    segs = ['intercept', 'task', ident(task_id)] if task_id else ['intercept', 'history']
    return read(lambda c: c.call('GET', segs, q), client)


# Approval rules.

# Fields of a rule that do not change what it matches or how it ranks, and fields ARTEX keeps for itself.
RULE_COSMETIC = {'id', 'name', 'message', 'description', 'note', 'created_at', 'updated_at', 'hit_count', 'last_hit_at'}

BUILTIN_PREFIX = '[built-in]'  # ARTEX applies deny rules named so to the planner and main agent too


def _priority(rule):
    p = rule.get('priority')
    return p if type(p) is int else 0


def _outranks(new, old, rule):
    """Whether new, saved over old (None for a new rule), comes before rule: ARTEX orders by priority, highest
    first, then by id, so a new rule loses a tie."""
    if old is not None and rule.get('id') == old.get('id'):
        return False
    if _priority(new) != _priority(rule):
        return _priority(new) > _priority(rule)
    ids = (old or {}).get('id'), rule.get('id')
    return all(type(i) is int for i in ids) and ids[0] < ids[1]


def rule_loosens(new, old=None, others=()):
    """A rule loosens approval when it allows, when it lets a timeout allow, when a deny or ask rule may stop
    applying (deleted, disabled, or changed in anything that decides what it matches or whether it wins: pattern,
    match type and target, tool, priority and the like), when a built-in rule loses its name, or when an ask rule
    comes to outrank a deny rule, since ARTEX lets the first match by priority decide. Otherwise only a rule's name
    and notes may change freely."""
    if new is None:
        return bool(old) and old.get('enabled') and old.get('action') in ('deny', 'ask')
    if new.get('enabled') and (new.get('action') == 'allow' or
                               (new.get('timeout_enabled') and new.get('timeout_action') == 'allow')):
        return True
    if old and str(old.get('name') or '').startswith(BUILTIN_PREFIX) and \
            not str(new.get('name') or '').startswith(BUILTIN_PREFIX):
        return True
    was = old if old and old.get('enabled') and old.get('action') != 'deny' else None
    if new.get('enabled') and new.get('action') != 'deny' and any(
            r.get('enabled') and r.get('action') == 'deny' and _outranks(new, old, r)
            and not (was and _outranks(was, old, r)) for r in others):
        return True
    if not (old and old.get('enabled') and old.get('action') in ('deny', 'ask')):
        return False
    return any(new.get(k) != old.get(k) for k in (set(new) | set(old)) - RULE_COSMETIC)


def _rule(rule_id, client):
    return next((r for r in rules(client) if str(r.get('id')) == str(rule_id)), None)


def save_rule(actor, body, rule_id=None, reason='', client=None):
    current = rules(client)
    old = next((r for r in current if str(r.get('id')) == str(rule_id)), None) if rule_id else None
    if rule_id and old is None:
        raise ArtexError(f'no rule {rule_id}')
    segs = ['intercept', 'rules', *([ident(rule_id)] if rule_id else [])]
    return _change(actor, 'intercept.rule.save', str(rule_id or body.get('name')), body,
                   rule_loosens(body, old, current),
                   reason, lambda c: c.call('PUT' if rule_id else 'POST', segs, body=body), client)


def toggle_rule(actor, rule_id, enabled, reason='', client=None):
    old = _rule(rule_id, client)
    if old is None:
        raise ArtexError(f'no rule {rule_id}')
    loosening = rule_loosens({**old, 'enabled': bool(enabled)}, old, rules(client))
    return _change(actor, 'intercept.rule.toggle', ident(rule_id), {'enabled': bool(enabled)}, loosening, reason,
                   lambda c: c.call('POST', ['intercept', 'rules', ident(rule_id), 'toggle'],
                                    body={'enabled': bool(enabled)}), client)


def delete_rule(actor, rule_id, reason='', client=None):
    old = _rule(rule_id, client)
    if old is None:
        raise ArtexError(f'no rule {rule_id}')
    return _change(actor, 'intercept.rule.delete', ident(rule_id), {'name': old.get('name')},
                   rule_loosens(None, old), reason,
                   lambda c: c.call('DELETE', ['intercept', 'rules', ident(rule_id)]), client)


def always_allow(actor, approval_id, reason, client=None):
    """Turns one held Bash command into a permanent allow rule."""
    return weaken(actor, 'intercept.always_allow', ident(approval_id), reason, {},
                  lambda c: c.call('POST', ['intercept', 'pending', ident(approval_id), 'always-allow']), client)


# The global asset blocklist.

def save_asset_rule(actor, body, rule_id=None, reason='', client=None):
    segs = ['asset-intercept', 'rules', *([ident(rule_id)] if rule_id else [])]
    return _change(actor, 'asset_rule.save', str(rule_id or body.get('pattern')), body,
                   bool(rule_id) or not body.get('enabled'), reason,
                   lambda c: c.call('PUT' if rule_id else 'POST', segs, body=body), client)


def toggle_asset_rule(actor, rule_id, enabled, reason='', client=None):
    return _change(actor, 'asset_rule.toggle', ident(rule_id), {'enabled': bool(enabled)}, not enabled, reason,
                   lambda c: c.call('POST', ['asset-intercept', 'rules', ident(rule_id), 'toggle'],
                                    body={'enabled': bool(enabled)}), client)


def delete_asset_rule(actor, rule_id, reason, client=None):
    return weaken(actor, 'asset_rule.delete', ident(rule_id), reason, {},
                  lambda c: c.call('DELETE', ['asset-intercept', 'rules', ident(rule_id)]), client)


# The judge and the tools that need approval.

def judge_loosens(new, old):
    """Any change while the judge is or becomes on. ARTEX allows a call no rule matches when the judge is off, and
    its mode, prompt and model decide what it lets through, so none of them is a harmless edit."""
    old = old or {}
    if not (new.get('enabled') or old.get('enabled')):
        return False
    return any(new.get(k) != old.get(k) for k in new)


def set_judge(actor, config, reason='', client=None):
    if not isinstance(config, dict):
        raise ArtexError('the judge configuration is a JSON object')
    fields(config, 'the judge configuration')
    old = judge(client)
    return _change(actor, 'intercept.judge', 'judge', config, judge_loosens(config, old), reason,
                   lambda c: c.call('PUT', ['intercept', 'judge'], body=config), client)


def set_tools(actor, tools, reason='', client=None):
    if not isinstance(tools, list) or not all(isinstance(t, str) and 0 < len(t) <= 200 for t in tools):
        raise ArtexError('the tools are a JSON list of tool names')
    removed = sorted(set(tool_config(client)) - set(tools))
    return _change(actor, 'intercept.tools', 'tool-config', {'enabled_tools': tools, 'removed': removed},
                   bool(removed), reason,
                   lambda c: c.call('PUT', ['intercept', 'tool-config'], body={'enabled_tools': tools}), client)


# Target gate exemptions: hosts any task reaches without approval.

def _pairs(rows):
    out = set()
    for r in rows:
        if not isinstance(r, dict):
            raise ArtexError('each exemption is an object {host, port, note}')
        port = r.get('port') or 0
        if type(port) is not int or not 0 <= port <= 65535:
            raise ArtexError(f'exemption port {port!r} must be a whole number from 0 to 65535')
        out.add((str(r.get('host') or '').lower(), port))
    return out


def set_exemptions(actor, rows, reason='', client=None):
    if not isinstance(rows, list):
        raise ArtexError('the exemptions are a JSON list of {host, port, note}')
    for r in rows:
        if isinstance(r, dict):
            fields(r, 'an exemption')
    added = sorted(_pairs(rows) - _pairs(exemptions(client).get('exemptions') or []))
    return _change(actor, 'target_gate.exemptions', 'exemptions',
                   {'count': len(rows), 'added': [f'{h}:{p}' for h, p in added]}, bool(added), reason,
                   lambda c: c.call('PUT', ['target-gate', 'exemptions'], body={'exemptions': rows}), client)
