# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Client for the subset of the ARTEX HTTP API that artexboard uses. ARTEX publishes no versioned API, so every
write runs behind a version gate (check_version). Field names follow
artex-research/analysis/spec/artex-board-control.openapi.yaml (ARTEX 64b5e5de).

Replies are plain dicts. Every text field in them is written by the agent from target-controlled data."""

import http.client
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from core.net import NoRedirect, is_loopback
from core.text import has_control, line

USERNAME = 'ARTEX'  # ARTEX has a single fixed account
USER_AGENT = 'artexboard'
MAX_RESPONSE = 16 << 20
MAX_ERROR = 64 << 10
MAX_ERROR_RUNES = 512
MAX_WAIVER_RUNES = 500
MAX_MESSAGE_RUNES = 4000
MAX_EXTEND_SECONDS = 3600
MAX_REPORT = 16 << 20
MAX_EVIDENCE = 256 << 20
MAX_UPLOAD = 32 << 20  # ARTEX's own HAR import limit
MAX_DOWNLOAD = 256 << 20
METHODS = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')
TOKEN_RENEW_AFTER = 6 * 24 * 3600  # sessions last 7 days with no refresh
TIMEOUT = 120
DEADLINE = 600  # seconds for a whole reply body, however slowly it arrives
FINDING_PAGE = 200  # ARTEX caps limit at 200
MAX_FINDING_PAGES = 100
ACTIVITY_PAGE = 500  # a shorter page means the log is drained
OPERATOR_PREFIX = 'OPERATOR INPUT REQUESTED:'

TASK_MODES = ('goal', 'coverage')
COVERAGE_PROFILES = ('web_api', 'auth_access', 'recon_surface')
RULE_ACTIONS = ('block', 'allow')
RULE_KINDS = ('exact_domain', 'domain_suffix', 'fuzzy_domain', 'exact_ip', 'fuzzy_ip', 'cidr', 'exact_url', 'fuzzy_url')
SCOPE_KINDS = ('company', 'root_domain', 'subdomain', 'ip', 'cidr', 'icp', 'keyword', 'app')
TERMINAL_STATUSES = ('done', 'failed', 'timeout')

# FindingDTO fields artexboard keeps; a revision is the hash of exactly these.
FINDING_FIELDS = (
    'id', 'finding_id', 'task_id', 'name', 'vulnclass', 'severity', 'status', 'report_state', 'summary', 'evidence',
    'report', 'poe_level', 'verification_status', 'verification_note', 'counterevidence', 'confidence_rationale',
    'traffic_count', 'evidence_version', 'report_evidence_version', 'report_stale', 'traffic_bindings', 'assets', 'ts',
)

_ID = re.compile(r'^[1-9][0-9]{0,18}$')
_REQUEST_ID = re.compile(r'^[A-Za-z0-9._:-]{1,128}$')


class ArtexError(Exception):
    pass


class InvalidID(ArtexError):
    def __init__(self):
        super().__init__('artex: id must be a positive decimal integer')


class UnsafeTask(ArtexError):
    def __init__(self):
        super().__init__('artex: refusing to create a task without turbo=false, target_gate=true and timeout_seconds>0')


class VersionNotAllowed(ArtexError):
    pass


class APIError(ArtexError):
    """A non-2xx reply. message is the server's {"error"} text, made safe and truncated."""

    def __init__(self, method, path, status, message):
        self.method, self.path, self.status, self.message = method, path, status, message
        super().__init__(f'artex: {method} {path}: {status} {message}')

    @property
    def retryable(self):
        # 503 also covers ARTEX's "session store unavailable", which must not trigger a re-login.
        return self.status in (429, 502, 503, 504)


def definite(exc):
    """Whether a failed write certainly did not take effect. Gateway errors and 500s can arrive after ARTEX acted."""
    return isinstance(exc, APIError) and exc.status not in (500, 502, 504)


def _no_surrogates(obj):
    """JSON may carry lone surrogates (\\udc80), which cannot be stored, hashed or shown as UTF-8; replace them."""
    text = json.dumps(obj, ensure_ascii=False)
    try:
        text.encode()
        return obj
    except UnicodeEncodeError:
        return json.loads(text.encode(errors='replace'))


def valid_id(s):
    return isinstance(s, str) and bool(_ID.match(s)) and int(s) < 2**63


def _id(s):
    if not valid_id(str(s)):
        raise InvalidID()
    return str(s)


def check_version(health, allowed):
    version = health.get('version') or ''
    if not version:
        raise VersionNotAllowed('artex: server version is not on the allow-list: server reported no version')
    if version not in allowed:
        raise VersionNotAllowed(
            f'artex: server version is not on the allow-list: {version!r} (allowed: {", ".join(allowed) or "none"})')


def check_task_safety(req):
    if req.get('turbo') is not False or req.get('target_gate') is not True or not req.get('timeout_seconds', 0) > 0:
        raise UnsafeTask()


def guard_issues(task):
    """The approval guardrails a task breaks as ARTEX reports it. The time limit is the board's own (runs.limit):
    ARTEX does not report it."""
    out = []
    if task.get('turbo') is not False:
        out.append('turbo is on')
    if task.get('target_gate') is not True:
        out.append('the target gate is off')
    return out


def valid_waiver_reason(raw):
    reason = (raw or '').strip()
    if not reason:
        raise ArtexError('artex: a waiver reason is required')
    if len(reason) > MAX_WAIVER_RUNES:
        raise ArtexError(f'artex: waiver reason exceeds {MAX_WAIVER_RUNES} characters')
    if has_control(reason):
        raise ArtexError('artex: waiver reason must not contain control characters')
    return reason


def valid_operator_message(raw):
    """ARTEX's message rules: line breaks and tabs are kept; other control characters are refused."""
    msg = (raw or '').strip()
    if not msg:
        raise ArtexError('artex: the answer is empty')
    if len(msg) > MAX_MESSAGE_RUNES:
        raise ArtexError(f'artex: the answer exceeds {MAX_MESSAGE_RUNES} characters')
    if has_control(msg, allow='\n\t'):
        raise ArtexError('artex: the answer must not contain control characters')
    return msg


def is_terminal(task):
    return task.get('status') in TERMINAL_STATUSES


def is_operator_question(activity):
    return activity.get('kind') == 'user' and not activity.get('is_error') and \
        (activity.get('summary') or '').startswith(OPERATOR_PREFIX)


def normalise_finding(d):
    """The fields artexboard keeps, so equal findings hash equally whatever else ARTEX adds."""
    return {k: d[k] for k in FINDING_FIELDS if k in d}


def parse_origin(raw, allow_insecure=False):
    """An origin only. Plain http is allowed for loopback hosts; anywhere else it needs an explicit opt-in."""
    if not raw:
        raise ArtexError('the ARTEX address is not set')
    try:
        u = urllib.parse.urlsplit(raw)
        host = u.hostname
    except ValueError:
        raise ArtexError('ARTEX address: not a valid URL') from None
    if u.scheme not in ('http', 'https'):
        raise ArtexError('ARTEX address: scheme must be http or https')
    if not host:
        raise ArtexError('ARTEX address: host is missing')
    if u.username or u.password:
        raise ArtexError('ARTEX address: credentials must not be embedded in the URL')
    if u.path not in ('', '/') or u.query or u.fragment:
        raise ArtexError('ARTEX address: must be an origin such as http://127.0.0.1:8787')
    if u.scheme == 'http' and not is_loopback(host) and not allow_insecure:
        raise ArtexError('ARTEX address: plain http to a non-loopback host sends the session token in clear; use '
                         'https or set ARTEXBOARD_ALLOW_INSECURE_HTTP=true')
    return f'{u.scheme}://{u.netloc}'


class Client:
    """One ARTEX session. Safe for use from several threads."""

    def __init__(self, origin, password, timeout=TIMEOUT, now=time.monotonic):
        """password may be empty for the calls that need no session (auth_status)."""
        self.origin = origin.rstrip('/')
        self._password = password
        self._timeout = timeout
        self._now = now
        self._opener = urllib.request.build_opener(NoRedirect)
        self._lock = threading.Lock()
        self._token = ''
        self._issued = 0.0

    @classmethod
    def from_settings(cls):
        """A client for the connection the board uses now: the one saved in the admin, else the environment's."""
        from django.conf import settings

        from .connection import BOARD, current
        conf = current()
        origin = parse_origin(conf.url, settings.ARTEX_ALLOW_INSECURE_HTTP)
        if not conf.password:
            raise ArtexError('no ARTEX password is saved: set it under ARTEX connection in the admin'
                             if conf.source == BOARD else 'ARTEXBOARD_ARTEX_PASSWORD is not set')
        return cls(origin, conf.password)

    # transport

    def _url(self, segs, query=None):
        path = '/api/' + '/'.join(urllib.parse.quote(str(s), safe='') for s in segs)
        return self.origin + path + ('?' + urllib.parse.urlencode(query) if query else ''), path

    def _open(self, method, segs, query=None, body=None, token='', accept='application/json', content=None):
        """content, if given, is (bytes, content type) sent as is instead of a JSON body."""
        url, path = self._url(segs, query)
        data, ctype = content if content is not None else (
            json.dumps(body).encode() if body is not None else None, 'application/json')
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header('Accept', accept)
        req.add_header('User-Agent', USER_AGENT)
        if data is not None:
            req.add_header('Content-Type', ctype)
        if token:
            if not isinstance(token, str) or has_control(token):
                raise ArtexError(f'artex: {method} {path}: the session token is malformed')
            req.add_header('Authorization', 'Bearer ' + token)
        try:
            return self._opener.open(req, timeout=self._timeout), path
        except urllib.error.HTTPError as resp:
            return resp, path
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as exc:
            raise ArtexError(f'artex: {method} {path}: {line(str(getattr(exc, "reason", exc)), 200)}') from None

    @staticmethod
    def _chunks(resp, path):
        """The reply body in pieces, within DEADLINE however slowly it drips; a reply cut off is an ArtexError."""
        end = time.monotonic() + DEADLINE
        try:
            with resp:
                while chunk := resp.read(1 << 16):
                    yield chunk
                    if time.monotonic() > end:
                        raise ArtexError(f'artex: {path}: the reply took longer than {DEADLINE} s')
        except (http.client.HTTPException, OSError, ValueError) as exc:
            raise ArtexError(f'artex: {path}: the reply was cut off: {type(exc).__name__}') from None

    @classmethod
    def _read(cls, resp, path, limit):
        data = bytearray()
        for chunk in cls._chunks(resp, path):
            data += chunk
            if len(data) > limit:
                raise ArtexError(f'artex: {path}: response exceeds {limit} bytes')
        return bytes(data)

    @staticmethod
    def _check(method, path, status, data):
        if 200 <= status <= 299:
            return
        msg = {401: 'Unauthorized', 404: 'Not Found', 409: 'Conflict'}.get(status, f'HTTP {status}')
        try:
            err = json.loads(data).get('error')
            if isinstance(err, str) and err:
                msg = line(err, MAX_ERROR_RUNES)
        except (ValueError, AttributeError, RecursionError):
            pass
        raise APIError(method, path, status, msg)

    def _session(self):
        with self._lock:
            if self._token and self._now() - self._issued < TOKEN_RENEW_AFTER:
                return self._token
            if not self._password:
                raise ArtexError('artex: password is required')
            resp, path = self._open('POST', ['auth', 'login'], body={'username': USERNAME, 'password': self._password})
            data = self._read(resp, path, MAX_ERROR)
            self._check('POST', path, resp.status, data)
            try:
                token = json.loads(data).get('token')
            except (ValueError, AttributeError):
                token = None
            if not token:
                raise ArtexError('artex: login returned no token')
            self._token, self._issued = token, self._now()
            return token

    def _public(self, method, segs, body=None):
        """A call that needs no session."""
        resp, path = self._open(method, segs, body=body)
        data = self._read(resp, path, MAX_ERROR)
        self._check(method, path, resp.status, data)
        try:
            out = json.loads(data)
        except ValueError:
            raise ArtexError(f'artex: {path}: response is not JSON') from None
        if not isinstance(out, dict):
            raise ArtexError(f'artex: {path}: response is not an object')
        return out

    def auth_status(self):
        """Whether ARTEX has its password yet."""
        return self._public('GET', ['auth', 'status']).get('initialized') is True

    def initialise(self, setup_token):
        """Give a new ARTEX this client's password, with the one-time setup token from its log."""
        token = self._public('POST', ['auth', 'init'], {'password': self._password, 'setup_token': setup_token}
                             ).get('token')
        if isinstance(token, str) and token:
            with self._lock:
                self._token, self._issued = token, self._now()

    def reset_session(self):
        with self._lock:
            self._token = ''

    def _authed(self, method, segs, query=None, body=None, accept='application/json', content=None):
        """Open a request with the session, logging in again once on 401."""
        for attempt in range(2):
            token = self._session()
            resp, path = self._open(method, segs, query, body, token, accept, content)
            if resp.status == 401 and attempt == 0:
                self._read(resp, path, MAX_ERROR)
                with self._lock:
                    if self._token == token:
                        self._token = ''
                continue
            return resp, path

    def _do(self, method, segs, query=None, body=None, raw=False, content=None):
        resp, path = self._authed(method, segs, query, body, content=content)
        data = self._read(resp, path, MAX_RESPONSE)
        self._check(method, path, resp.status, data)
        if raw:
            return data
        if not data.strip():
            return {}
        try:
            return _no_surrogates(json.loads(data))
        except (ValueError, RecursionError):
            raise ArtexError(f'artex: decode {method} {path}: not JSON') from None

    def _obj(self, method, segs, query=None, body=None):
        """_do for an endpoint that answers with a JSON object."""
        r = self._do(method, segs, query, body)
        if not isinstance(r, dict):
            raise ArtexError(f'artex: {method} /api/{"/".join(map(str, segs))}: expected a JSON object')
        return r

    def _stream(self, segs, query, accept, out, limit, headers=None):
        """GET a 2xx body into the binary file out, refusing more than limit bytes. Returns the size. headers, a
        dict, receives the reply's headers."""
        resp, path = self._authed('GET', segs, query, accept=accept)
        if not 200 <= resp.status <= 299:
            self._check('GET', path, resp.status, self._read(resp, path, MAX_ERROR))
        if headers is not None:
            headers.update({k.lower(): v for k, v in resp.headers.items()})
        n = 0
        for chunk in self._chunks(resp, path):
            n += len(chunk)
            if n > limit:
                raise ArtexError(f'artex: {path}: response exceeds {limit} bytes')
            out.write(chunk)
        return n

    # API

    def health(self):
        """GET /api/health with the session, so version is present. ARTEX answers an expired session here with 200
        and no version instead of 401, so a missing version forces one fresh login."""
        h = self._obj('GET', ['health'])
        if h.get('version'):
            return h
        self.reset_session()
        return self._obj('GET', ['health'])

    def get_json(self, segs, query=None):
        """Raw JSON of a read-only endpoint, for contract checks."""
        return self._do('GET', segs, query)

    def create_task(self, req):
        check_task_safety(req)
        return self._obj('POST', ['tasks'], body=req)

    def get_task(self, task_id):
        return self._obj('GET', ['tasks', _id(task_id)])

    def list_tasks(self):
        return self._obj('GET', ['tasks']).get('tasks') or []

    def control(self, task_id, action):
        """Pause or resume. ARTEX has no stop action; see waive_goal."""
        if action not in ('pause', 'resume'):
            raise ArtexError(f'artex: unsupported control action {action!r}')
        return self._obj('POST', ['tasks', _id(task_id), 'control'], body={'action': action})

    def extend(self, task_id, seconds):
        """Add seconds to a bounded task's timeout; 409 for a terminal task or one without a timeout."""
        if not isinstance(seconds, int) or not 1 <= seconds <= MAX_EXTEND_SECONDS:
            raise ArtexError(f'artex: extension must be 1-{MAX_EXTEND_SECONDS} seconds')
        return self._obj('POST', ['tasks', _id(task_id), 'extend'], body={'seconds': seconds})

    def list_goals(self, task_id):
        return self._obj('GET', ['tasks', _id(task_id), 'goals']).get('goals') or []

    def waive_goal(self, task_id, goal_id, reason):
        """Settle an open goal as abandoned. ARTEX revives the task so the planner re-judges completion."""
        reason = valid_waiver_reason(reason)
        return self._obj('PATCH', ['tasks', _id(task_id), 'goals', _id(goal_id)],
                        body={'state': 'abandoned', 'reason': reason})

    def add_scope(self, task_id, kind, value, reason=''):
        """Register an operator-approved scope row; sandbox egress opens only for these."""
        if kind not in SCOPE_KINDS or not (value or '').strip():
            raise ArtexError(f'artex: invalid scope row kind={kind!r}')
        body = {'kind': kind, 'value': value}
        if reason:
            body['reason'] = reason
        return self._obj('POST', ['tasks', _id(task_id), 'scope'], body=body)

    def list_pending(self):
        return self._obj('GET', ['intercept', 'pending']).get('pending') or []

    def decide(self, pending_id, allow):
        """Relay a human decision. A 409 means it was already decided."""
        decision = 'allowed' if allow else 'denied'
        self._obj('POST', ['intercept', 'pending', _id(pending_id), 'decide'], body={'decision': decision})

    def list_findings(self, task_id):
        """Every finding row of a task. Rows carry no report Markdown; use get_finding for that."""
        task_id = _id(task_id)
        out, seen = [], set()
        for page in range(1, MAX_FINDING_PAGES + 1):
            q = {'task_id': task_id, 'page': page, 'limit': FINDING_PAGE, 'sort': 'time'}
            r = self._obj('GET', ['exploration', 'findings'], q)
            items = r.get('items') or []
            for f in items:
                fid = f.get('finding_id') or ''
                if fid and fid not in seen:
                    seen.add(fid)
                    out.append(f)
            if len(items) < FINDING_PAGE or len(out) >= (r.get('total') or 0):
                return out
        raise ArtexError(f'artex: task {task_id} has more than {MAX_FINDING_PAGES * FINDING_PAGE} findings')

    def get_finding(self, finding_id):
        return self._obj('GET', ['exploration', 'findings', _id(finding_id)])

    def list_retests(self, finding_id):
        return self._obj('GET', ['exploration', 'findings', _id(finding_id), 'retests']).get('retests') or []

    def export_evidence(self, finding_id, out):
        """Write one finding's md-zip export to out; it can be checked offline with artex-evidence-verify."""
        q = {'scope': 'selected', 'format': 'md-zip', 'ids': _id(finding_id)}
        return self._stream(['exploration', 'findings', 'export'], q, 'application/zip', out, MAX_EVIDENCE)

    def task_report(self, task_id):
        """ARTEX's own Markdown report for a task."""
        import io
        buf = io.BytesIO()
        self._stream(['report'], {'task': _id(task_id)}, 'text/markdown', buf, MAX_REPORT)
        return buf.getvalue().decode('utf-8', errors='replace')

    def outcome(self, task_id):
        return self._obj('GET', ['tasks', _id(task_id), 'outcome'])

    def activity(self, task_id, since):
        """Entries after since, oldest first, and the cursor to pass next time."""
        if since < 0:
            raise ArtexError('artex: activity cursor must not be negative')
        q = {'task': _id(task_id), 'since': since, 'limit': ACTIVITY_PAGE}
        r = self._obj('GET', ['exploration', 'activity'], q)
        cursor = r.get('cursor') or 0
        if type(cursor) is not int:
            raise ArtexError('artex: activity cursor is not a whole number')
        items = r.get('items') or []
        if not isinstance(items, list):
            raise ArtexError('artex: activity items are not a list')
        return items, max(cursor, since)

    def intent_state(self, task_id, intent_id):
        """(state, found) of one of a task's intents (open, running, paused, done, ...)."""
        task_id, intent_id = _id(task_id), _id(intent_id)
        # Intents are listed newest first below "before"; the first item is the intent itself when it exists.
        q = {'task': task_id, 'before': int(intent_id) + 1, 'limit': 1}
        for it in self._obj('GET', ['exploration', 'intents'], q).get('items') or []:
            if it.get('id') == intent_id and not it.get('inherited'):
                return it.get('state') or '', True
        return '', False

    def intent_activity(self, task_id, intent_id, since):
        q = {'task': _id(task_id), 'intent': _id(intent_id), 'since': max(since, 0), 'limit': ACTIVITY_PAGE}
        return self._obj('GET', ['exploration', 'activity'], q).get('items') or []

    def answer_operator(self, task_id, intent_id, message, request_id):
        """Deliver a human answer to an intent paused by ask_operator; 409 unless the task runs and the intent
        is paused."""
        message = valid_operator_message(message)
        if not _REQUEST_ID.match(request_id or ''):
            raise ArtexError("artex: request id must be 1-128 of letters, digits, '.', '_', ':' or '-'")
        self._obj('POST', ['tasks', _id(task_id), 'intents', _id(intent_id), 'messages'],
                 body={'message': message, 'request_id': request_id})

    # LLM settings. ARTEX never returns a key; one is sent only when it is replaced.

    def llm_profiles(self):
        return self._obj('GET', ['llm', 'profiles']).get('profiles') or []

    def llm_pool(self):
        """Whether failover is on, and the chain in order with each profile's breaker state."""
        return self._obj('GET', ['llm', 'pool'])

    def save_llm_profile(self, body):
        """Create (id 0) or update a profile. Returns its id."""
        return str(self._obj('POST', ['llm', 'profiles'], body=body).get('id') or '')

    def delete_llm_profile(self, profile_id):
        self._obj('DELETE', ['llm', 'profiles', _id(profile_id)])

    def activate_llm_profile(self, profile_id):
        self._obj('POST', ['llm', 'profiles', 'active'], body={'id': int(_id(profile_id))})

    def test_llm_profile(self, profile_id):
        """One minimal completion through a stored profile: {ok, latency_ms, model} or {ok: false, error}."""
        return self._obj('POST', ['llm', 'test'], body={'profile_id': int(_id(profile_id))})

    def set_llm_pool(self, enabled, bind_fallback):
        self._obj('PUT', ['settings'], body={'llm_pool_enabled': bool(enabled),
                                            'llm_pool_bind_fallback': bool(bind_fallback)})

    def reset_llm_pool(self, profile_id):
        self._obj('POST', ['llm', 'pool', 'reset'], body={'id': int(_id(profile_id))})

    def llm_usage(self, task_id):
        """One task's token use by model."""
        return self._obj('GET', ['llm', 'records', 'by-model'], {'task': _id(task_id)}).get('models') or []

    # Generic calls, for the console pages that stand in for ARTEX's own UI. segs are path segments after /api/,
    # each quoted whole; a segment that is an id should be checked with valid_id first.

    def call(self, method, segs, query=None, body=None):
        """A JSON request; returns the decoded reply ({} for an empty one)."""
        if method not in METHODS:
            raise ArtexError(f'artex: unsupported method {method!r}')
        return self._do(method, [str(s) for s in segs], _query(query), body)

    def send(self, method, segs, data, content_type, query=None):
        """A request with a raw body (an upload); returns the decoded reply."""
        if method not in METHODS:
            raise ArtexError(f'artex: unsupported method {method!r}')
        if len(data) > MAX_UPLOAD:
            raise ArtexError(f'artex: upload exceeds {MAX_UPLOAD} bytes')
        return self._do(method, [str(s) for s in segs], _query(query), content=(data, content_type))

    def download(self, segs, out, query=None, accept='*/*', limit=MAX_DOWNLOAD):
        """GET a body into the binary file out. Returns (size, headers)."""
        headers = {}
        n = self._stream([str(s) for s in segs], _query(query), accept, out, limit, headers)
        return n, headers


def _query(query):
    """A query without unset values; booleans as ARTEX expects them."""
    if not query:
        return None
    out = {k: ('true' if v is True else 'false' if v is False else v) for k, v in query.items()
           if v is not None and v != ''}
    return out or None


def multipart(fields=None, files=None):
    """(body, content type) of a multipart/form-data request. files maps a field name to (filename, bytes)."""
    boundary = 'artexboard-' + secrets.token_hex(16)
    parts = []
    for name, value in (fields or {}).items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{_header_value(name)}"\r\n\r\n'
                     .encode() + str(value).encode() + b'\r\n')
    for name, (filename, data) in (files or {}).items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{_header_value(name)}"; '
                     f'filename="{_header_value(filename)}"\r\nContent-Type: application/octet-stream\r\n\r\n'
                     .encode() + data + b'\r\n')
    parts.append(f'--{boundary}--\r\n'.encode())
    return b''.join(parts), f'multipart/form-data; boundary={boundary}'


def _header_value(s):
    s = str(s)
    if has_control(s) or '"' in s or '\\' in s:
        raise ArtexError('artex: a form name or file name has characters that cannot be sent')
    return s
