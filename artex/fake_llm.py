# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The LLM part of the fake ARTEX: profiles, the failover pool and its switches, the connection test and token use
by model. Like ARTEX it never returns a key; keys() shows what was stored, for tests that check pass-through."""

import threading

FORMATS = ('openai', 'anthropic', 'openai-responses', 'ollama', 'bedrock-gateway')
MASKED = '__masked__'
_HIDDEN = ('api_key', 'proxy')
_PRICES = ('price_input_per_m', 'price_output_per_m', 'price_cache_read_per_m', 'price_cache_write_per_m')
_KEPT = (*_PRICES, 'extra_body', 'session_header_key', 'session_header_mode', 'session_recovery_mode',
         'prompt_cache_key_mode')


def profile_dict(**fields):
    """A stored profile with ARTEX's defaults; api_key and proxy are the secrets the DTO hides."""
    p = {
        'id': 0, 'name': '', 'format': 'anthropic', 'base_url': '', 'model': '', 'api_key': '', 'proxy': '',
        'rate_per_second': 0, 'rate_per_minute': 0, 'context_window_k': 0, 'thinking_type': '',
        'reasoning_effort': '', 'is_default': False, 'priority': 0, 'pool_exclude': False, 'streaming': True,
        'max_tokens': 0, 'max_tokens_field': '', 'extra_body': '{}', 'session_header_key': '', 'user_agent': '',
        'session_header_mode': 'off', 'session_recovery_mode': 'off', 'prompt_cache_key_mode': 'off',
        'retry': {}, **{k: 0 for k in _PRICES},
    }
    p.update(fields)
    return p


class FakeLLM:
    def __init__(self):
        self._mu = threading.RLock()
        self._profiles = {}
        self._next = 1
        self._health = {}
        self._usage = []
        self.enabled = False
        self.bind_fallback = False
        self.tests = 0

    # test helpers

    def add_profile(self, **fields):
        with self._mu:
            pid = self._next
            self._next += 1
            self._profiles[pid] = profile_dict(**fields, id=pid)
            if fields.get('is_default'):
                self._activate(pid)
            return str(pid)

    def keys(self):
        with self._mu:
            return {p['name']: p['api_key'] for p in self._profiles.values()}

    def stored(self, pid):
        with self._mu:
            return dict(self._profiles[int(pid)])

    def trip(self, pid, error='HTTP 529 overloaded'):
        with self._mu:
            self._health[int(pid)] = {'fails': 3, 'trips': 1, 'last_error': error}

    def set_usage(self, *rows):
        with self._mu:
            self._usage = [dict(r) if isinstance(r, dict) else r for r in rows]

    def unknown_ids(self, ids):
        with self._mu:
            return [i for i in ids or [] if not isinstance(i, int) or i not in self._profiles]

    # serving: (status, body), or None for a path that is not about LLMs

    def route(self, m, p, q, body):
        with self._mu:
            if (m, p) == ('GET', '/api/llm/profiles'):
                return 200, {'profiles': [self._dto(x) for x in self._profiles.values()]}
            if (m, p) == ('POST', '/api/llm/profiles'):
                return self._save(body if isinstance(body, dict) else {})
            if (m, p) == ('POST', '/api/llm/profiles/active'):
                pid = (body or {}).get('id')
                if pid not in self._profiles:
                    return 500, {'error': 'sql: no rows in result set'}
                self._activate(pid)
                return 200, {'ok': True}
            if m == 'DELETE' and p.startswith('/api/llm/profiles/'):
                return self._delete(p.removeprefix('/api/llm/profiles/'))
            if (m, p) == ('GET', '/api/llm/pool'):
                return 200, self._pool()
            if (m, p) == ('POST', '/api/llm/pool/reset'):
                pid = (body or {}).get('id') or 0
                for k in [k for k in self._health if not pid or k == pid]:
                    del self._health[k]
                return 200, self._pool()
            if (m, p) == ('POST', '/api/llm/test'):
                return self._test((body or {}).get('profile_id'))
            if (m, p) == ('PUT', '/api/settings'):
                if 'llm_pool_enabled' in (body or {}):
                    self.enabled = bool(body['llm_pool_enabled'])
                if 'llm_pool_bind_fallback' in (body or {}):
                    self.bind_fallback = bool(body['llm_pool_bind_fallback'])
                return 200, {'llm_pool_enabled': self.enabled, 'llm_pool_bind_fallback': self.bind_fallback}
            if (m, p) == ('GET', '/api/llm/records/by-model'):
                if not q.get('task'):
                    return 400, {'error': 'missing task'}
                return 200, {'models': list(self._usage)}
        return None

    def _dto(self, x):
        d = {k: v for k, v in x.items() if k not in _HIDDEN}
        d['id'] = str(x['id'])
        d['proxy'] = MASKED if x['proxy'] else ''
        d['proxy_set'] = bool(x['proxy'])
        d['api_key_hint'] = '…' + x['api_key'][-4:] if len(x['api_key']) >= 4 else ''
        d['custom_headers_set'] = False
        return d

    def _save(self, b):
        pid = b.get('id') or 0
        if not isinstance(pid, int):
            return 400, {'error': 'json: cannot unmarshal string into Go struct field .id of type int64'}
        if b.get('format') not in FORMATS:
            return 400, {'error': 'unknown format'}
        if not (b.get('name') or '').strip() or not (b.get('model') or '').strip():
            return 400, {'error': 'name and model are required'}
        if any(x['name'] == b['name'] and x['id'] != pid for x in self._profiles.values()):
            return 500, {'error': 'duplicate key value violates unique constraint "llm_profiles_name_key"'}
        old = self._profiles.get(pid) if pid else None
        if pid and old is None:
            return 404, {'error': 'LLM profile not found'}
        proxy = b.get('proxy') or ''
        if proxy.startswith(MASKED):
            if old is None:
                return 400, {'error': 'proxy is a masked placeholder but no stored proxy to keep'}
            proxy = old['proxy']
        key = (b.get('api_key') or '').strip()
        if old and (old['format'], old['base_url'], old['proxy']) != (b['format'], b.get('base_url') or '', proxy) \
                and not key and old['api_key']:
            return 400, {'error': 'enter the API key when changing the provider, base URL or proxy; the saved key '
                                  'is only sent over the route it was saved for'}
        # As in ARTEX, a plain field the save omits is reset; prices and the shadowed fields are kept.
        new = profile_dict()
        for k in new:
            if k in b and k not in ('id', 'is_default', *_HIDDEN):
                new[k] = b[k]
            elif old and k in _KEPT:
                new[k] = old[k]
        new['streaming'] = b.get('streaming', True) is not False
        new.update(id=pid, is_default=bool(old and old['is_default']), proxy=proxy,
                   api_key=key or (old['api_key'] if old else ''))
        if not pid:
            pid = new['id'] = self._next
            self._next += 1
        self._profiles[pid] = new
        return 200, {'id': pid}

    def _delete(self, raw):
        pid = int(raw) if raw.isdigit() else 0
        x = self._profiles.get(pid)
        if x is None:
            return 404, {'error': 'LLM profile not found'}
        if x['is_default']:
            return 409, {'error': 'the currently active LLM profile cannot be deleted; activate another profile first'}
        del self._profiles[pid]
        return 200, {'deleted': pid}

    def _activate(self, pid):
        for x in self._profiles.values():
            x['is_default'] = x['id'] == pid

    def _pool(self):
        chain = []
        for x in self._profiles.values():
            h = self._health.get(x['id'], {})
            chain.append({'profile_id': str(x['id']), 'name': x['name'], 'model': x['model'], 'format': x['format'],
                          'priority': x['priority'], 'active': x['is_default'], 'excluded': x['pool_exclude'],
                          'state': 'tripped' if h else 'ok', 'fails': h.get('fails', 0), 'trips': h.get('trips', 0),
                          'cooldown_secs': 60 if h else 0, 'last_error': h.get('last_error', '')})
        chain.sort(key=lambda c: (not c['active'], -c['priority'], int(c['profile_id'])))
        return {'enabled': self.enabled, 'bind_fallback': self.bind_fallback, 'chain': chain}

    def _test(self, pid):
        x = self._profiles.get(pid)
        if x is None:
            return 200, {'ok': False, 'error': 'profile not found'}
        self.tests += 1
        if not x['api_key'] and x['format'] != 'ollama':
            return 200, {'ok': False, 'error': 'HTTP 401: invalid x-api-key'}
        return 200, {'ok': True, 'latency_ms': 12, 'model': x['model'], 'reply': 'pong', 'policy': {}}
