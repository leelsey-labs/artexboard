# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""An in-memory fake of the ARTEX endpoints artexboard uses, for tests only. It listens on 127.0.0.1 on a random
port and holds one task (id 42 by default), running with two open goals and one met.

    fake = FakeArtex().start()
    self.addCleanup(fake.stop)
    with override_settings(**fake.settings()):
        ...

overrides maps 'METHOD /path' to a handler that receives a FakeRequest and returns (status, body) or
(status, body, headers); a dict or list body is sent as JSON, str or bytes as is."""

import json
import threading
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from artex.client import Client
from artex.fake_llm import FakeLLM

PASSWORD = 'test-password'
SETUP_TOKEN = 'setup-token-0123'
VERSION = '0.7.2'
TASK_ID = '42'


@dataclass(frozen=True)
class FakeRequest:
    method: str
    path: str
    query: str
    body: str
    headers: dict

    def json(self):
        try:
            return json.loads(self.body or 'null')
        except ValueError:
            return None

    def params(self):
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.query, keep_blank_values=True).items()}


def task_dict(**fields):
    """A TaskDTO with every field the board reads."""
    t = {
        'id': TASK_ID, 'name': 'board:test', 'description': '', 'goal': '', 'status': 'running', 'created_at': '',
        'completed_at': '', 'last_activity_unix': 0, 'paused': False, 'queued': False, 'goals_total': 3,
        'goals_met': 1, 'in_flight': 0, 'findings': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
        'target_gate': True, 'turbo': False, 'llm_profile_ids': [], 'llm_failover_state': 'default',
    }
    t.update(fields)
    return t


def finding_dict(**fields):
    """A FindingDTO with ARTEX's defaults for the fields not given."""
    f = {
        'id': '', 'finding_id': '', 'task_id': TASK_ID, 'vulnclass': '', 'severity': '', 'status': '',
        'report_state': '', 'summary': '', 'evidence': '', 'poe_level': 0, 'verification_status': '',
        'verification_note': '', 'traffic_count': 0, 'evidence_version': 0, 'report_evidence_version': 0,
        'report_stale': False, 'ts': '',
    }
    f.update(fields)
    return f


def activity_dict(**fields):
    a = {'seq': 0, 'intent_id': '', 'worker': '', 'ts': '', 'kind': '', 'is_error': False, 'summary': ''}
    a.update(fields)
    return a


def pending_dict(**fields):
    p = {
        'id': 5, 'task_id': TASK_ID, 'agent_name': 'worker-1', 'tool_name': 'Bash',
        'tool_input': {'command': 'curl https://app.example.test/\x1b[31m'}, 'status': 'pending', 'decided_by': '',
        'reason': '', 'created_at': '2026-12-15T12:00:00Z',
        'risk': {'score': 40, 'level': 'medium', 'reasons': ['network']},
    }
    p.update(fields)
    return p


def evidence_bytes(finding_id, version):
    """What the fake exports for a finding at an evidence version."""
    return f'PK-fake-md-zip finding={finding_id} version={version}'.encode()


class FakeArtex:
    def __init__(self, password=PASSWORD, version=VERSION):
        self.password = password
        self.setup_token = SETUP_TOKEN
        self.version = version
        self.overrides = {}
        self._mu = threading.RLock()
        self._logins = 0
        self._tokens = set()
        self._requests = []
        self._task = task_dict()
        self._goals = [
            {'id': '7', 'text': 'goal seven', 'state': 'open', 'ts': ''},
            {'id': '8', 'text': 'goal eight', 'state': 'met', 'ts': ''},
            {'id': '9', 'text': 'goal nine', 'state': 'open', 'ts': ''},
        ]
        self._findings = []
        self._retests = {}
        self._activity = []
        self._intents = {}
        self._messages = []
        self._pending = [pending_dict()]
        self._decided = set()
        self._scope = []
        self.llm = FakeLLM()
        self._server = None
        self._thread = None

    # lifecycle

    def start(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _any(self):
                fake._serve(self)

            do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _any

        self._server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, args=(0.05,), name='fake-artex',
                                        daemon=True)
        self._thread.start()
        return self

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=5)
            self._server = self._thread = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    @property
    def url(self):
        host, port = self._server.server_address[:2]
        return f'http://{host}:{port}'

    def client(self, password=None, **kwargs):
        return Client(self.url, password or self.password, **kwargs)

    def settings(self, versions=None):
        """Values for override_settings that point artexboard at this fake."""
        return {
            'ARTEX_URL': self.url, 'ARTEX_PASSWORD': self.password, 'ARTEX_ALLOW_INSECURE_HTTP': False,
            'ARTEX_ALLOWED_VERSIONS': [self.version] if versions is None else list(versions),
        }

    # inspection

    def logins(self):
        with self._mu:
            return self._logins

    def requests(self):
        """Every authenticated request received, in order."""
        with self._mu:
            return list(self._requests)

    def paths(self):
        return [f'{r.method} {r.path}' for r in self.requests()]

    def messages(self):
        """Operator messages delivered, as 'intent:message'."""
        with self._mu:
            return list(self._messages)

    def scope(self):
        with self._mu:
            return [dict(s) for s in self._scope]

    def decided(self):
        with self._mu:
            return set(self._decided)

    @property
    def task(self):
        with self._mu:
            return dict(self._task)

    def goals(self):
        with self._mu:
            return [dict(g) for g in self._goals]

    # seeding

    def revoke_tokens(self):
        with self._mu:
            self._tokens.clear()

    def set_task(self, **fields):
        with self._mu:
            self._task.update(fields)

    def set_goals(self, *goals):
        with self._mu:
            self._goals = [dict(g) for g in goals]

    def set_findings(self, *findings):
        with self._mu:
            self._findings = [finding_dict(**f) for f in findings]

    def set_retests(self, finding_id, *retests):
        with self._mu:
            self._retests[str(finding_id)] = [dict(r) for r in retests]

    def add_activity(self, *entries):
        """Append activity entries; seq is assigned in order."""
        with self._mu:
            for a in entries:
                self._activity.append(activity_dict(**{**a, 'seq': len(self._activity) + 1}))

    def set_intent(self, intent_id, state):
        with self._mu:
            self._intents[str(intent_id)] = state

    def set_pending(self, *pending):
        with self._mu:
            self._pending = [pending_dict(**p) for p in pending]

    def create_task(self, req):
        """Record a created task as ARTEX would, for overrides that simulate a reply lost after the task was made."""
        with self._mu:
            self._task = task_dict(
                id=self._task['id'], name=(req.get('name') or '').strip(), goal=req.get('goal') or '',
                description=req.get('description') or '', turbo=bool(req.get('turbo')),
                target_gate=bool(req.get('target_gate')), llm_profile_ids=list(req.get('llm_profile_ids') or []))
            return dict(self._task)

    # serving

    def _serve(self, h):
        n = int(h.headers.get('Content-Length') or 0)
        body = h.rfile.read(n).decode('utf-8', errors='replace') if n else ''
        u = urllib.parse.urlsplit(h.path)
        req = FakeRequest(h.command, u.path, u.query, body, dict(h.headers.items()))
        route = f'{req.method} {req.path}'
        try:
            if route == 'POST /api/auth/login':
                result = self._login(req)
            elif route == 'GET /api/auth/status':
                result = 200, {'initialized': bool(self.password)}
            elif route == 'POST /api/auth/init':
                result = self._init(req)
            else:
                authed = self._authed(h.headers.get('Authorization') or '')
                if route == 'GET /api/health' and not authed:
                    result = 200, {'ok': True}
                elif not authed:
                    result = 401, {'error': 'unauthorized'}
                else:
                    with self._mu:
                        self._requests.append(req)
                    handler = self.overrides.get(route)
                    result = handler(req) if handler else self._route(req)
        except Exception as exc:  # a broken test handler should fail the test, not hang it
            result = 500, {'error': f'fake: {exc!r}'}
        _write(h, *result)

    def _route(self, req):
        q = req.params()
        p = req.path
        tid = self.task['id']
        t = f'/api/tasks/{tid}'
        m = req.method
        if (m, p) == ('GET', '/api/health'):
            return 200, {'ok': True, 'service': 'artex', 'version': self.version}
        llm = self.llm.route(m, p, q, req.json())
        if llm is not None:
            return llm
        if (m, p) == ('POST', '/api/tasks'):
            body = req.json() or {}
            if self.llm.unknown_ids(body.get('llm_profile_ids')):
                return 400, {'error': 'LLM profile not found or not usable (no API key for the key-requiring formats)'}
            return 201, self.create_task(body)
        if (m, p) == ('GET', '/api/tasks'):
            return 200, {'tasks': [self.task], 'active': tid}
        if (m, p) == ('GET', t):
            return 200, self.task
        if (m, p) == ('GET', t + '/goals'):
            return 200, {'goals': self.goals()}
        if m == 'PATCH' and p.startswith(t + '/goals/'):
            return self._waive(p.removeprefix(t + '/goals/'))
        if (m, p) == ('POST', t + '/scope'):
            return self._add_scope(req.json() or {})
        if (m, p) == ('POST', t + '/control'):
            action = (req.json() or {}).get('action')
            with self._mu:
                self._task['paused'] = action == 'pause'
                return 200, {'id': tid, 'paused': self._task['paused'], 'queued': False,
                             'status': self._task['status']}
        if (m, p) == ('POST', t + '/extend'):
            secs = int((req.json() or {}).get('seconds') or 0)
            return 200, {'id': tid, 'added_seconds': secs, 'timeout_seconds': 3600 + secs, 'deadline_at': 0,
                         'remaining_seconds': secs}
        if (m, p) == ('GET', t + '/outcome'):
            with self._mu:
                return 200, {'task_id': int(tid), 'status': self._task['status'],
                             'findings': {'total': len(self._findings)}, 'retests': {}, 'tokens': {},
                             'tool_calls': 3, 'wall_seconds': 60}
        if m == 'POST' and p.startswith(t + '/intents/') and p.endswith('/messages'):
            return self._message(p.removeprefix(t + '/intents/').removesuffix('/messages'), req.json() or {})
        if (m, p) == ('GET', '/api/intercept/pending'):
            with self._mu:
                return 200, {'pending': [dict(x) for x in self._pending if x['status'] == 'pending']}
        if m == 'POST' and p.startswith('/api/intercept/pending/') and p.endswith('/decide'):
            return self._decide(p.removeprefix('/api/intercept/pending/').removesuffix('/decide'))
        if (m, p) == ('GET', '/api/exploration/findings') and q.get('task_id') == tid:
            return self._list_findings(q)
        if (m, p) == ('GET', '/api/exploration/findings/export'):
            return self._export(q)
        if m == 'GET' and p.startswith('/api/exploration/findings/') and p.endswith('/retests'):
            with self._mu:
                fid = p.removeprefix('/api/exploration/findings/').removesuffix('/retests')
                return 200, {'retests': list(self._retests.get(fid, []))}
        if m == 'GET' and p.startswith('/api/exploration/findings/'):
            return self._finding(p.removeprefix('/api/exploration/findings/'))
        if (m, p) == ('GET', '/api/exploration/activity') and q.get('task') == tid:
            return self._list_activity(q)
        if (m, p) == ('GET', '/api/exploration/intents') and q.get('task') == tid:
            return self._list_intents(q)
        if (m, p) == ('GET', '/api/report') and q.get('task') == tid:
            return 200, f'# ARTEX report for task {tid}\n', {'Content-Type': 'text/markdown; charset=utf-8'}
        return 404, {'error': f'not found: {m} {p}'}

    def _login(self, req):
        body = req.json()
        if not isinstance(body, dict) or body.get('username') != 'ARTEX' or body.get('password') != self.password:
            return 401, {'error': 'Incorrect username or password'}
        with self._mu:
            self._logins += 1
            token = f'tok-{self._logins}'
            self._tokens.add(token)
        return 200, {'token': token}

    def _init(self, req):
        body = req.json()
        body = body if isinstance(body, dict) else {}
        with self._mu:
            if self.password:
                return 403, {'error': 'Password is already set'}
            if body.get('setup_token') != self.setup_token:
                return 403, {'error': 'Invalid setup token'}
            pw = body.get('password')
            if not isinstance(pw, str) or len(pw) < 12 or len(pw.encode()) > 72:
                return 400, {'error': 'invalid password'}
            self.password = pw
            self._logins += 1
            token = f'tok-{self._logins}'
            self._tokens.add(token)
        return 200, {'token': token}

    def _authed(self, header):
        token = header.removeprefix('Bearer ') if header.startswith('Bearer ') else None
        with self._mu:
            return token is not None and token in self._tokens

    def _waive(self, goal_id):
        with self._mu:
            for g in self._goals:
                if g['id'] != goal_id:
                    continue
                if g['state'] != 'open':
                    return 409, {'error': 'only an open goal can be waived'}
                g['state'], g['waived_by_operator'] = 'abandoned', True
                return 200, dict(g)
        return 404, {'error': 'goal not found'}

    def _add_scope(self, body):
        with self._mu:
            for s in self._scope:
                if (s['kind'], s['value']) == (body.get('kind'), body.get('value')):
                    return 200, dict(s)
            item = {'id': len(self._scope) + 1, 'kind': body.get('kind'), 'value': body.get('value'),
                    'source': 'manual', 'reason': body.get('reason') or '', 'approved_by_operator': True}
            self._scope.append(item)
            return 200, dict(item)

    def _decide(self, pid):
        with self._mu:
            for x in self._pending:
                if str(x['id']) == pid:
                    if x['status'] != 'pending':
                        return 409, {'error': 'already decided'}
                    x['status'] = 'decided'
                    self._decided.add(int(pid))
                    return 200, {'ok': True}
        return 404, {'error': 'not found'}

    def _list_findings(self, q):
        try:
            page, limit = int(q.get('page', '')), int(q.get('limit', ''))
        except ValueError:
            page = limit = 0
        if page < 1 or not 1 <= limit <= 200:
            return 400, {'error': 'bad paging'}
        with self._mu:
            rows = self._findings[(page - 1) * limit:page * limit]
            items = [{k: v for k, v in f.items() if k not in ('report', 'traffic_bindings')} for f in rows]
            return 200, {'items': items, 'total': len(self._findings), 'page': page, 'page_size': limit}

    def _finding(self, fid):
        with self._mu:
            for f in self._findings:
                if f['finding_id'] == fid:
                    return 200, dict(f)
        return 404, {'error': 'finding not found'}

    def _export(self, q):
        if q.get('scope') != 'selected' or q.get('format') != 'md-zip':
            return 400, {'error': 'bad export'}
        with self._mu:
            for f in self._findings:
                if f['finding_id'] == q.get('ids'):
                    return 200, evidence_bytes(f['finding_id'], f['evidence_version']), \
                        {'Content-Type': 'application/zip'}
        return 404, {'error': 'no findings'}

    def _list_activity(self, q):
        since, limit, intent = int(q.get('since') or 0), int(q.get('limit') or 0), q.get('intent', '')
        items, cursor = [], since
        with self._mu:
            for a in self._activity:
                if a['seq'] > since and len(items) < limit and (not intent or a['intent_id'] == intent):
                    items.append(dict(a))
                    cursor = a['seq']
        return 200, {'items': items, 'cursor': cursor}

    def _list_intents(self, q):
        """The paged form: newest first, ids below 'before'."""
        before, limit = int(q.get('before') or 0), int(q.get('limit') or 0)
        with self._mu:
            ids = sorted((int(i) for i in self._intents if before <= 0 or int(i) < before), reverse=True)
            items = [{'id': str(n), 'type': 'intent', 'state': self._intents[str(n)]} for n in ids[:limit]]
        return 200, {'items': items, 'has_more': len(ids) > len(items)}

    def _message(self, intent, body):
        with self._mu:
            if self._task['paused']:
                return 409, {'error': 'Task is paused; resume the task before sending a message to the Worker'}
            if self._intents.get(intent) != 'paused':
                return 409, {'error': 'Only a paused Worker accepts messages; pause it first'}
            self._intents[intent] = 'running'
            msg = body.get('message') or ''
            self._messages.append(f'{intent}:{msg}')
            self._activity.append(activity_dict(seq=len(self._activity) + 1, intent_id=intent, worker='user',
                                                kind='user', summary=msg))
            return 200, {'id': intent, 'state': 'running', 'accepted': True, 'request_id': body.get('request_id')}


def _write(h, status, body=None, headers=None):
    headers = dict(headers or {})
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode()
        headers.setdefault('Content-Type', 'application/json')
    elif isinstance(body, str):
        data = body.encode()
    else:
        data = body or b''
    h.send_response(status)
    for k, v in headers.items():
        h.send_header(k, v)
    h.send_header('Content-Length', str(len(data)))
    h.end_headers()
    if h.command != 'HEAD':
        h.wfile.write(data)
