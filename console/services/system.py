# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""ARTEX's system settings, described once in SPEC: where each collection is read, how an item is saved or
deleted, which extra actions it has, and which changes loosen a guardrail. Secrets come back from ARTEX masked and
go back the same way, so the board never holds them."""

import hashlib
import re

from artex.client import MAX_UPLOAD, ArtexError, multipart

from ..gate import fields, ident, read, weaken, write

_KEY = re.compile(r'^\w[\w.-]{0,127}\Z')  # letters of any script: skills may have non-ASCII names


def key(value):
    """An ARTEX id or a string key such as an agent key or skill name, safe as one path segment."""
    value = str(value)
    if not _KEY.match(value) or '..' in value:
        raise ArtexError('not a valid key')
    return value

STRIP = ('id', 'created_at', 'updated_at', 'version', 'last_used', 'calls', 'tasks', 'usage_agents', 'secret_keys',
         'mcp_count', 'skill_count', 'tool_count', 'builtin', 'running', 'asset_count')


def _was_off(old, key):
    return not (old or {}).get(key)


def _agent_loosens(new, old):
    return any(new.get(k) is True and _was_off(old, k) for k in ('interactive_shell', 'web_search'))


SPEC = {
    'agents': {
        'title': 'Agents', 'path': ['agents'], 'key': 'agents', 'id': 'key', 'label': 'name',
        'fields': ('role', 'enabled', 'max_turns', 'run_seconds', 'web_search', 'interactive_shell'),
        'create': ('POST', ['agents']), 'template': {'key': '', 'name': '', 'description': ''},
        'save': ('PUT', ['agents', '{id}', 'config']), 'delete': ('DELETE', ['agents', '{id}']),
        'loosens': _agent_loosens, 'detail': True,
        'note': 'Turning on web search or an interactive shell widens what an agent can do.',
    },
    'tools': {
        'title': 'Tools', 'path': ['tools'], 'key': 'tools', 'id': 'key', 'label': 'key',
        'fields': ('kind', 'description', 'agents'), 'save': ('PUT', ['tools', '{id}']),
        # ARTEX's PUT /tools/{key} keeps a custom tool's kind and code; its own route changes them.
        'custom_save': ('PUT', ['tools', 'custom', '{id}']),
        'create': ('POST', ['tools', 'custom']),
        'template': {'key': '', 'description': '', 'kind': 'script', 'exec': {'code': '', 'timeout_ms': 30000},
                     'schema': {'type': 'object', 'properties': {}}, 'agents': [], 'enabled': False,
                     'deferred': False},
        'delete': ('DELETE', ['tools', 'custom', '{id}']),
        'actions': {'reset': ('POST', ['tools', '{id}', 'reset'])},
        'note': 'A custom tool is a script the agents run on the ARTEX host.',
    },
    'mcp': {
        'title': 'MCP servers', 'path': ['mcp'], 'key': 'servers', 'id': 'id', 'label': 'name',
        'fields': ('transport', 'command', 'url', 'enabled'), 'create': ('POST', ['mcp']),
        'template': {'name': '', 'transport': 'stdio', 'command': '', 'args': [], 'env': {}},
        'delete': ('DELETE', ['mcp', '{id}']), 'actions': {'refresh': ('POST', ['mcp', '{id}', 'refresh'])},
    },
    'skills': {
        'title': 'Skills', 'path': ['skills'], 'key': 'skills', 'id': 'name', 'label': 'name',
        'fields': ('description', 'license', 'calls', 'last_used'), 'create': ('POST', ['skills']),
        'template': {'name': '', 'description': '', 'license': '', 'compatibility': '', 'mcps': [],
                     'instructions': ''},
        'save': ('PUT', ['skills', '{id}', 'meta']), 'delete': ('DELETE', ['skills', '{id}']), 'upload': True,
    },
    'notify': {
        'title': 'Notification channels', 'path': ['notify', 'channels'], 'key': 'channels', 'id': 'id',
        'label': 'name', 'fields': ('kind', 'enabled', 'mode', 'rate_per_min'),
        'create': ('POST', ['notify', 'channels']),
        'template': {'name': '', 'kind': '', 'enabled': False, 'mode': 'realtime', 'config': {}, 'filter': {}},
        'save': ('PATCH', ['notify', 'channels', '{id}']), 'delete': ('DELETE', ['notify', 'channels', '{id}']),
        'actions': {'test': ('POST', ['notify', 'channels', '{id}', 'test'])},
    },
    'chat-bridges': {
        'title': 'Chat bridges', 'path': ['chat-bridges'], 'key': None, 'id': 'kind', 'label': 'kind',
        'fields': ('enabled', 'status'), 'save': ('PUT', ['chat-bridges', '{id}']),
        'actions': {'test': ('POST', ['chat-bridges', '{id}', 'test'])},
        'loosens': lambda new, old: bool(new.get('enabled')) and any(
            new.get(k) != (old or {}).get(k) for k in new if k not in STRIP and k != 'status'),
        'note': 'A chat bridge can answer approvals from outside the board, so turning one on, or changing who may '
                'answer through it or its bot, is a guardrail change.',
    },
    'proxy-pool': {
        'title': 'Proxy pool', 'path': ['proxy-pool'], 'key': 'entries', 'id': 'id', 'label': 'label',
        'fields': ('enabled', 'active', 'egress_ip', 'last_check_ok'), 'create': ('POST', ['proxy-pool']),
        'template': {'label': '', 'address': '', 'enabled': False}, 'save': ('PATCH', ['proxy-pool', '{id}']),
        'delete': ('DELETE', ['proxy-pool', '{id}']),
        'actions': {'activate': ('POST', ['proxy-pool', '{id}', 'activate']),
                    'check': ('POST', ['proxy-pool', '{id}', 'check'])},
    },
    'task-templates': {
        'title': 'Task templates', 'path': ['task-templates'], 'key': 'templates', 'id': 'id', 'label': 'name',
        'fields': ('description', 'category_id'), 'create': ('POST', ['task-templates']),
        'template': {'name': '', 'description': '', 'goal': '', 'category_id': None, 'intercept_rules': []},
        'save': ('PATCH', ['task-templates', '{id}']), 'delete': ('DELETE', ['task-templates', '{id}']),
        'note': 'Board runs take their settings from check profiles; templates serve tasks started elsewhere.',
    },
}

SETTINGS = {
    'general': (['settings'], 'Settings', 'null keeps a stored value and "" clears it. Secrets show as masked.'),
    'dnslog': (['settings', 'dnslog'], 'DNSLog', 'The token is write-only.'),
    'ssrf': (['settings', 'ssrf-verification'], 'SSRF verification', ''),
}
TESTS = {
    'web-search': ['settings', 'web-search', 'test'], 'global-proxy': ['settings', 'global-proxy', 'test'],
    'dnslog': ['settings', 'dnslog', 'test'], 'python': ['settings', 'python', 'detect'],
    'retention': ['traffic', 'retention', 'run'],
}


def spec(name):
    if name not in SPEC:
        raise ArtexError(f'no such collection {name!r}')
    return SPEC[name]


def _segs(segs, item_id=None):
    return [key(item_id) if s == '{id}' else s for s in segs]


def items(name, client=None):
    s = spec(name)
    r = read(lambda c: c.call('GET', s['path']), client)
    rows = r if s['key'] is None else (r.get(s['key']) if isinstance(r, dict) else None)
    return [x for x in rows or [] if isinstance(x, dict)]


def item(name, item_id, client=None):
    s = spec(name)
    return next((x for x in items(name, client) if str(x.get(s['id'])) == str(item_id)), None)


def editable(value):
    return {k: v for k, v in (value or {}).items() if k not in STRIP}


def loosens(name, new, old):
    fn = spec(name).get('loosens')
    return bool(fn and fn(new, old))


def save(actor, name, body, item_id=None, reason='', client=None):
    s = spec(name)
    if not isinstance(body, dict):
        raise ArtexError('the body is a JSON object')
    fields(body, 'the body')
    method, segs = s['save'] if item_id else s.get('create') or (None, None)
    if method is None:
        raise ArtexError('this cannot be created here')
    old = item(name, item_id, client) if item_id else None
    if old is not None and s.get('custom_save') and not old.get('system'):
        method, segs = s['custom_save']
    target = str(item_id or body.get(s['id']) or body.get('name') or name)
    detail = {'keys': sorted(body)[:40]}
    fn = (lambda c: c.call(method, _segs(segs, item_id), body=body))
    if loosens(name, body, old):
        return weaken(actor, f'system.{name}.save', target, reason, detail, fn, client)
    return write(actor, f'system.{name}.save', target, detail, fn, client)


def act(actor, name, item_id, action, client=None):
    s = spec(name)
    if action == 'delete' and s.get('delete'):
        method, segs = s['delete']
    elif action in s.get('actions', {}):
        method, segs = s['actions'][action]
    else:
        raise ArtexError(f'unknown action {action!r}')
    return write(actor, f'system.{name}.{action}', key(item_id), {},
                 lambda c: c.call(method, _segs(segs, item_id)), client)


def setting(key, client=None):
    return read(lambda c: c.call('GET', SETTINGS[key][0]), client)


# Settings that widen what the agents may do, stop deny constraints reaching them, or stop or shorten evidence.
GUARDED_SETTINGS = ('web_search_enabled', 'constraints_inject_planner', 'constraints_inject_worker',
                    'traffic_capture', 'llm_record', 'traffic_retention_days', 'global_proxy')


def setting_loosens(key, new, old):
    return key == 'general' and any(k in new and new[k] is not None and new[k] != (old or {}).get(k)
                                    for k in GUARDED_SETTINGS)


def save_setting(actor, key, body, reason='', client=None):
    if not isinstance(body, dict):
        raise ArtexError('the settings are a JSON object')
    fields(body, 'the settings')
    detail = {'keys': sorted(body)[:60]}
    fn = (lambda c: c.call('PUT', SETTINGS[key][0], body=body))
    if setting_loosens(key, body, setting(key, client)):
        return weaken(actor, f'system.settings.{key}', key, reason, detail, fn, client)
    return write(actor, f'system.settings.{key}', key, detail, fn, client)


PRUNES = ('retention',)  # deletes traffic, a run's included, past the retention period


def run_test(actor, key, reason='', client=None):
    fn = (lambda c: c.call('POST', TESTS[key]))
    if key in PRUNES:
        return weaken(actor, f'system.test.{key}', key, reason, {}, fn, client)
    return write(actor, f'system.test.{key}', key, {}, fn, client)


# Agents beyond their configuration.

AGENT_PARTS = {
    'prompt': ('PUT', ['agents', '{id}', 'prompt']), 'wrapup': ('PUT', ['agents', '{id}', 'wrapup']),
    'timeout-wrapup': ('PUT', ['agents', '{id}', 'wrapup', 'task-timeout']),
    'visibility': ('PUT', ['agents', '{id}', 'visibility']),
}
AGENT_RESETS = {
    'prompt': ['agents', '{id}', 'prompt', 'reset'], 'wrapup': ['agents', '{id}', 'wrapup', 'reset'],
    'timeout-wrapup': ['agents', '{id}', 'wrapup', 'task-timeout', 'reset'],
}


def agent(agent_key, client=None):
    return read(lambda c: {'detail': c.call('GET', ['agents', key(agent_key)]),
                           'triggers': c.call('GET', ['agents', key(agent_key), 'triggers']).get('triggers') or []},
                client)


def save_agent_part(actor, agent_key, part, body, client=None):
    method, segs = AGENT_PARTS[part]
    return write(actor, f'system.agent.{part}', key(agent_key), {'keys': sorted(body)[:20]},
                 lambda c: c.call(method, _segs(segs, agent_key), body=body), client)


def reset_agent_part(actor, agent_key, part, client=None):
    return write(actor, f'system.agent.{part}.reset', key(agent_key), {},
                 lambda c: c.call('POST', _segs(AGENT_RESETS[part], agent_key)), client)


def save_trigger(actor, agent_key, body, trigger_id=None, client=None):
    if not isinstance(body, dict):
        raise ArtexError('a trigger is a JSON object')
    if trigger_id:
        return write(actor, 'system.trigger.save', ident(trigger_id), {'agent': key(agent_key)},
                     lambda c: c.call('PATCH', ['triggers', ident(trigger_id)], body=body), client)
    return write(actor, 'system.trigger.create', key(agent_key), {'kind': str(body.get('kind') or '')[:40]},
                 lambda c: c.call('POST', ['agents', key(agent_key), 'triggers'], body=body), client)


def delete_trigger(actor, trigger_id, client=None):
    return write(actor, 'system.trigger.delete', ident(trigger_id), {},
                 lambda c: c.call('DELETE', ['triggers', ident(trigger_id)]), client)


# Status pages.

def browser_status(client=None):
    return read(lambda c: c.call('GET', ['browser', 'status']), client)


def sync_status(client=None):
    """The sync status, and its projects when the data source can list them; ARTEX cannot before it is set up."""
    def get(c):
        out = {'status': c.call('GET', ['sync', 'scopesentry', 'status'])}
        try:
            out['projects'] = c.call('GET', ['sync', 'scopesentry', 'projects'])
        except ArtexError as exc:
            out['projects_error'] = str(exc)
        return out
    return read(get, client)


def sync_now(actor, client=None):
    return write(actor, 'system.sync.run', 'scopesentry', {},
                 lambda c: c.call('POST', ['sync', 'scopesentry', 'sync']), client)


def sync_source(actor, body, client=None):
    if not isinstance(body, dict):
        raise ArtexError('the data source is a JSON object')
    return write(actor, 'system.sync.source', 'scopesentry', {'keys': sorted(body)[:20]},
                 lambda c: c.call('POST', ['sync', 'scopesentry', 'datasource'], body=body), client)


def deliveries(page=1, state='', client=None):
    return read(lambda c: c.call('GET', ['notify', 'deliveries'], {'page': page, 'page_size': 50,
                                                                    'state': state[:20]}), client)


def retry_delivery(actor, delivery_id, client=None):
    return write(actor, 'system.notify.retry', ident(delivery_id), {},
                 lambda c: c.call('POST', ['notify', 'deliveries', ident(delivery_id), 'retry']), client)


def upload_skill(actor, name, data, overwrite=False, client=None):
    if len(data) > MAX_UPLOAD:
        raise ArtexError('the skill archive is too large')
    body, ctype = multipart(files={'file': (name, data)})
    return write(actor, 'system.skills.upload', name, {'sha256': hashlib.sha256(data).hexdigest()},
                 lambda c: c.send('POST', ['skills', 'upload'], body, ctype, {'overwrite': 'true'} if overwrite else None), client)
