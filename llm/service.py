# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""ARTEX's LLM profiles and failover pool. Every change passes the version gate and is audited. An API key goes
straight through to ARTEX, which keeps it encrypted: it is never stored, logged or audited here, and the audit log
records only whether one was replaced."""

from artex.client import APIError, ArtexError
from core.text import line
from runs.services import ServiceError, writer
from runs.services.session import connect

FORMATS = ('anthropic', 'openai', 'openai-responses', 'ollama', 'bedrock-gateway')
# Fields ARTEX reports but does not take back on save; everything else is sent back as read, since a field a save
# omits is reset (the proxy comes back masked and is kept).
REPORTED_ONLY = ('id', 'api_key_hint', 'proxy_set', 'custom_headers_set', 'is_default')


def overview(client=None):
    """(profiles, pool) as ARTEX reports them."""
    c = connect(client)
    return c.llm_profiles(), c.llm_pool()


def find(client, pid):
    for p in client.llm_profiles():
        if str(p.get('id')) == str(pid):
            return p
    raise ServiceError(f'ARTEX has no LLM profile {pid}')


def _scrub(text, secret):
    """text without the secret, nor the start of it where ARTEX's message was cut short."""
    text = text.replace(secret, '[key]')
    body = text.removesuffix('…')
    for n in range(len(secret) - 1, 3, -1):
        if body.endswith(secret[:n]):
            return body[:-n] + '[key]…'
    return text


def _without(secret, fn):
    """fn, with any error that quotes the secret re-raised without it."""
    def call():
        try:
            return fn()
        except APIError as exc:
            if secret and _scrub(exc.message, secret) != exc.message:
                raise APIError(exc.method, exc.path, exc.status, _scrub(exc.message, secret)) from None
            raise
        except ArtexError as exc:
            if secret and _scrub(str(exc), secret) != str(exc):
                raise ArtexError(_scrub(str(exc), secret)) from None
            raise
    return call


def save(actor, pid, fields, api_key='', *, client=None):
    """Create (no pid) or update a profile from the form's fields. Returns its id."""
    w = writer(actor, client)
    base = {k: v for k, v in find(w.client, pid).items() if k not in REPORTED_ONLY} if pid else {}
    body = {**base, **fields, 'id': int(pid or 0)}
    if api_key:
        body['api_key'] = api_key
    detail = {'name': fields['name'], 'format': fields['format'], 'model': fields['model'],
              'base_url': fields.get('base_url'), 'key': 'replaced' if api_key else 'unchanged'}
    return w.log.do('llm.profile.save', pid or 'new', detail,
                    _without(api_key, lambda: w.client.save_llm_profile(body)))


def _named(action, actor, pid, fn, client):
    w = writer(actor, client)
    p = find(w.client, pid)
    return w.log.do(action, pid, {'name': p.get('name'), 'model': p.get('model')}, lambda: fn(w.client))


def delete(actor, pid, *, client=None):
    _named('llm.profile.delete', actor, pid, lambda c: c.delete_llm_profile(pid), client)


def activate(actor, pid, *, client=None):
    _named('llm.profile.activate', actor, pid, lambda c: c.activate_llm_profile(pid), client)


def reset(actor, pid, *, client=None):
    _named('llm.pool.reset', actor, pid, lambda c: c.reset_llm_pool(pid), client)


def test(actor, pid, *, client=None):
    """One real completion through the profile, billed by its provider. A failed test is audited as an error."""
    def run(c):
        r = c.test_llm_profile(pid)
        if r.get('ok') is not True:
            raise ServiceError(f'test failed: {line(str(r.get("error") or "no reason given"), 300)}')
        return r
    return _named('llm.profile.test', actor, pid, run, client)


def set_pool(actor, enabled, bind_fallback, *, client=None):
    w = writer(actor, client)
    detail = {'enabled': 'on' if enabled else 'off', 'bind_fallback': 'on' if bind_fallback else 'off'}
    w.log.do('llm.pool.set', '', detail, lambda: w.client.set_llm_pool(enabled, bind_fallback))
