# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""OpenID Connect single sign-on: authorisation code flow with PKCE, state and nonce, a confidential client, and
RS256 ID tokens checked against the provider's published keys. Other signature algorithms are refused."""

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from django.conf import settings

from core.net import NoRedirect, is_loopback
from core.text import line

SESSION = 'ab_oidc'
FLOW_SECONDS = 600
CACHE_SECONDS = 3600
JWKS_REFRESH_SECONDS = 60
LEEWAY = 60
TIMEOUT = 10
MAX_RESPONSE = 1 << 20
SCOPES = 'openid email profile'
MIN_RSA_BITS = 2048
# DER prefix of a SHA-256 DigestInfo (RFC 8017, section 9.2).
SHA256_PREFIX = bytes.fromhex('3031300d060960864801650304020105000420')
# RFC 8176 methods by kind of factor. A provider's sign-in counts as two-step when it reports mfa, or methods
# of two different kinds; one method alone (an emailed one-time code, say) does not.
FACTORS = ({'pwd', 'pin', 'kba'}, {'otp', 'hwk', 'swk', 'sc', 'pop', 'sms', 'tel'},
           {'fpt', 'face', 'iris', 'retina', 'vbm'})

_opener = urllib.request.build_opener(NoRedirect)
_lock = threading.Lock()
_cache = {}


class OIDCError(Exception):
    pass


def enabled():
    return bool(settings.OIDC_ISSUER)


def _https(url, what):
    u = urllib.parse.urlsplit(url or '')
    if not u.hostname or u.username or u.password or u.fragment:
        raise OIDCError(f'{what} is not a valid URL')
    if u.scheme != 'https' and not (u.scheme == 'http' and is_loopback(u.hostname)):
        raise OIDCError(f'{what} must use https')
    return url


def _fetch(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, method='POST' if data is not None else 'GET')
    req.add_header('Accept', 'application/json')
    req.add_header('User-Agent', 'artexboard')
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        resp = _opener.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:
        resp = exc
    except (urllib.error.URLError, OSError) as exc:
        raise OIDCError(f'the identity provider is unreachable ({line(str(getattr(exc, "reason", exc)), 120)})') \
            from None
    with resp:
        body = resp.read(MAX_RESPONSE + 1)
        status = resp.status
    if len(body) > MAX_RESPONSE:
        raise OIDCError('the identity provider sent too large a response')
    try:
        doc = json.loads(body)
    except ValueError:
        doc = None
    if not 200 <= status <= 299:
        detail = doc.get('error') if isinstance(doc, dict) else ''
        raise OIDCError(f'the identity provider answered HTTP {status}'
                        + (f' ({line(str(detail), 80)})' if detail else ''))
    if not isinstance(doc, dict):
        raise OIDCError('the identity provider did not answer with a JSON object')
    return doc


def _cached(key, load, max_age=CACHE_SECONDS):
    with _lock:
        hit = _cache.get(key)
        if hit and time.monotonic() - hit[0] < max_age:
            return hit[1]
    value = load()
    with _lock:
        _cache[key] = (time.monotonic(), value)
    return value


def clear_cache():
    with _lock:
        _cache.clear()


def provider():
    """The discovery document, checked: it must name the configured issuer exactly."""
    issuer = settings.OIDC_ISSUER

    def load():
        doc = _fetch(_https(issuer, 'ARTEXBOARD_OIDC_ISSUER').rstrip('/') + '/.well-known/openid-configuration')
        if doc.get('issuer') != issuer:
            raise OIDCError('the discovery document names a different issuer')
        for key in ('authorization_endpoint', 'token_endpoint', 'jwks_uri'):
            _https(doc.get(key), key)
        return doc

    return _cached(('provider', issuer), load)


def _b64(seg):
    try:
        return base64.urlsafe_b64decode(seg + '=' * (-len(seg) % 4))
    except (ValueError, TypeError):
        raise OIDCError('the ID token is malformed') from None


def _b64e(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def begin(request, redirect_uri, next_url):
    """The provider URL to send the browser to. State, nonce and PKCE verifier stay in this session."""
    doc = provider()
    state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    request.session[SESSION] = {'state': state, 'nonce': nonce, 'verifier': verifier, 'at': time.time(),
                                'next': next_url}
    query = urllib.parse.urlencode({
        'response_type': 'code', 'client_id': settings.OIDC_CLIENT_ID, 'redirect_uri': redirect_uri,
        'scope': SCOPES, 'state': state, 'nonce': nonce,
        'code_challenge': _b64e(hashlib.sha256(verifier.encode()).digest()), 'code_challenge_method': 'S256',
    })
    endpoint = doc['authorization_endpoint']
    return endpoint + ('&' if urllib.parse.urlsplit(endpoint).query else '?') + query


def finish(request, redirect_uri):
    """The checked ID token claims and the page to return to. The flow record is used once."""
    flow = request.session.pop(SESSION, None)
    if not isinstance(flow, dict) or time.time() - flow.get('at', 0) > FLOW_SECONDS:
        raise OIDCError('the sign-in expired or was started in another browser; start again')
    error = request.GET.get('error')
    if error:
        raise OIDCError(f'the identity provider refused the sign-in ({line(error, 80)})')
    if not hmac.compare_digest(request.GET.get('state', '').encode(), flow['state'].encode()):
        raise OIDCError('the sign-in response does not match this browser; start again')
    code = request.GET.get('code', '')
    if not code:
        raise OIDCError('the identity provider returned no authorisation code')
    doc = provider()
    form = {'grant_type': 'authorization_code', 'code': code, 'redirect_uri': redirect_uri,
            'code_verifier': flow['verifier']}
    headers = {'Content-Type': 'application/x-www-form-urlencoded'}
    methods = doc.get('token_endpoint_auth_methods_supported') or ['client_secret_basic']
    if 'client_secret_basic' not in methods and 'client_secret_post' in methods:
        form.update(client_id=settings.OIDC_CLIENT_ID, client_secret=settings.OIDC_CLIENT_SECRET)
    else:
        pair = (urllib.parse.quote(settings.OIDC_CLIENT_ID, safe='') + ':'
                + urllib.parse.quote(settings.OIDC_CLIENT_SECRET, safe=''))
        headers['Authorization'] = 'Basic ' + base64.b64encode(pair.encode()).decode('ascii')
    tokens = _fetch(doc['token_endpoint'], urllib.parse.urlencode(form).encode(), headers)
    id_token = tokens.get('id_token')
    if not isinstance(id_token, str):
        raise OIDCError('the identity provider returned no ID token')
    return validate(id_token, flow['nonce']), flow.get('next') or ''


def _key(kid, force=False):
    def load():
        return _fetch(provider()['jwks_uri'])

    keys = _cached(('jwks', settings.OIDC_ISSUER), load, max_age=JWKS_REFRESH_SECONDS if force else CACHE_SECONDS)
    candidates = [k for k in keys.get('keys') or [] if isinstance(k, dict) and k.get('kty') == 'RSA'
                  and k.get('use', 'sig') == 'sig' and k.get('alg', 'RS256') == 'RS256']
    if kid is not None:
        candidates = [k for k in candidates if k.get('kid') == kid]
    return candidates[0] if len(candidates) == 1 else None


def verify_rs256(signing_input, signature, jwk):
    """RSASSA-PKCS1-v1_5 with SHA-256. The expected encoding is built and compared whole, never parsed."""
    try:
        n = int.from_bytes(_b64(jwk['n']))
        e = int.from_bytes(_b64(jwk['e']))
    except (KeyError, TypeError):
        return False
    size = (n.bit_length() + 7) // 8
    if n.bit_length() < MIN_RSA_BITS or e < 3 or len(signature) != size:
        return False
    s = int.from_bytes(signature)
    if s >= n:
        return False
    digest = hashlib.sha256(signing_input).digest()
    expected = b'\x00\x01' + b'\xff' * (size - 3 - len(SHA256_PREFIX) - len(digest)) + b'\x00' + SHA256_PREFIX + digest
    return hmac.compare_digest(pow(s, e, n).to_bytes(size), expected)


def validate(token, nonce, now=None):
    parts = token.split('.')
    if len(parts) != 3:
        raise OIDCError('the ID token is malformed')
    try:
        header, claims = json.loads(_b64(parts[0])), json.loads(_b64(parts[1]))
    except ValueError:
        raise OIDCError('the ID token is malformed') from None
    if not isinstance(header, dict) or not isinstance(claims, dict) or header.get('alg') != 'RS256':
        raise OIDCError('the ID token is not signed with RS256')
    kid = header.get('kid')
    jwk = _key(kid) or _key(kid, force=True)
    if jwk is None or not verify_rs256(f'{parts[0]}.{parts[1]}'.encode('ascii'), _b64(parts[2]), jwk):
        raise OIDCError('the ID token signature is not valid')
    now = time.time() if now is None else now
    aud = claims.get('aud')
    audiences = aud if isinstance(aud, list) else [aud]
    checks = (
        (claims.get('iss') == settings.OIDC_ISSUER, 'the ID token is from another issuer'),
        (settings.OIDC_CLIENT_ID in audiences, 'the ID token is for another client'),
        (len(audiences) == 1 or claims.get('azp') == settings.OIDC_CLIENT_ID, 'the ID token is for another client'),
        (isinstance(claims.get('exp'), (int, float)) and claims['exp'] > now - LEEWAY, 'the ID token has expired'),
        (isinstance(claims.get('iat'), (int, float)) and claims['iat'] < now + LEEWAY,
         'the ID token was issued in the future'),
        (isinstance(claims.get('nonce'), str) and hmac.compare_digest(claims['nonce'].encode(), nonce.encode()),
         'the ID token does not belong to this sign-in'),
        (isinstance(claims.get('sub'), str) and 0 < len(claims['sub']) <= 255, 'the ID token has no subject'),
    )
    for ok, message in checks:
        if not ok:
            raise OIDCError(message)
    return claims


def has_mfa(claims):
    amr = claims.get('amr')
    if not isinstance(amr, list):
        return False
    methods = {m for m in amr if isinstance(m, str)}
    return 'mfa' in methods or sum(bool(methods & kind) for kind in FACTORS) >= 2
