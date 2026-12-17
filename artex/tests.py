# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from django.test import SimpleTestCase

from artex import client as artex
from artex.fake import FakeArtex


def safe_request(**changes):
    req = {'name': 'n', 'goal': 'g', 'timeout_seconds': 60, 'turbo': False, 'target_gate': True}
    req.update(changes)
    return req


class ClientTests(SimpleTestCase):
    def setUp(self):
        self.fake = FakeArtex().start()
        self.addCleanup(self.fake.stop)
        self.client = self.fake.client()

    def test_create_task_sends_guard_flags_explicitly(self):
        task = self.client.create_task(safe_request())
        self.assertEqual(task['id'], '42')
        body = json.loads(self.fake.requests()[0].body)
        self.assertIs(body['turbo'], False)
        self.assertIs(body['target_gate'], True)
        self.assertEqual(body['timeout_seconds'], 60)

    def test_create_task_refuses_unsafe_requests(self):
        for unsafe in ({'turbo': True}, {'target_gate': False}, {'timeout_seconds': 0}, {'turbo': None}):
            with self.subTest(unsafe=unsafe), self.assertRaises(artex.UnsafeTask):
                self.client.create_task(safe_request(**unsafe))
        req = safe_request()
        del req['turbo']
        with self.assertRaises(artex.UnsafeTask):
            self.client.create_task(req)
        self.assertEqual(self.fake.requests(), [])

    def test_relogin_once_on_401(self):
        self.client.get_task('42')
        self.fake.revoke_tokens()
        self.client.get_task('42')
        self.assertEqual(self.fake.logins(), 2)

    def test_503_is_retryable_and_keeps_session(self):
        self.fake.overrides['GET /api/tasks/42'] = lambda r: (503, '{"error":"session store unavailable \\u001b[2J"}')
        with self.assertRaises(artex.APIError) as cm:
            self.client.get_task('42')
        self.assertEqual(cm.exception.status, 503)
        self.assertTrue(cm.exception.retryable)
        self.assertNotIn('\x1b', cm.exception.message)
        self.assertEqual(self.fake.logins(), 1)

    def test_wrong_password_fails(self):
        with self.assertRaises(artex.APIError) as cm:
            self.fake.client(password='wrong').health()
        self.assertEqual(cm.exception.status, 401)
        self.assertEqual(cm.exception.path, '/api/auth/login')
        self.assertNotIn('wrong', str(cm.exception))

    def test_redirects_are_not_followed(self):
        hit = threading.Event()

        class Other(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                hit.set()
                self.send_response(200)
                self.end_headers()

        other = ThreadingHTTPServer(('127.0.0.1', 0), Other)
        threading.Thread(target=other.serve_forever, daemon=True).start()
        self.addCleanup(other.server_close)
        self.addCleanup(other.shutdown)
        target = f'http://127.0.0.1:{other.server_address[1]}/steal'
        self.fake.overrides['GET /api/tasks/42'] = lambda r: (302, b'', {'Location': target})
        with self.assertRaises(artex.APIError) as cm:
            self.client.get_task('42')
        self.assertEqual(cm.exception.status, 302)
        self.assertFalse(hit.is_set(), 'redirect was followed with the session token')

    def test_invalid_ids_never_reach_the_server(self):
        for bad in ('', '0', '-1', '007', '42/../1', '1e3', '9223372036854775808'):
            with self.subTest(id=bad), self.assertRaises(artex.InvalidID):
                self.client.get_task(bad)
        with self.assertRaises(artex.InvalidID):
            self.client.waive_goal('42', 'x', 'r')
        self.assertEqual(self.fake.requests(), [])

    def test_waive_goal(self):
        with self.assertRaises(artex.ArtexError):
            self.client.waive_goal('42', '7', '  ')
        g = self.client.waive_goal('42', '7', 'stopped by board')
        self.assertEqual(g['state'], 'abandoned')
        req = self.fake.requests()[0]
        self.assertEqual((req.method, req.path), ('PATCH', '/api/tasks/42/goals/7'))
        self.assertEqual(json.loads(req.body)['state'], 'abandoned')
        with self.assertRaises(artex.APIError) as cm:
            self.client.waive_goal('42', '8', 'again')
        self.assertEqual(cm.exception.status, 409)

    def test_check_version(self):
        artex.check_version({'version': '0.7.2'}, ['0.7.2'])
        for v in ('', '0.7.1', '0.7.2-rc1'):
            with self.subTest(version=v), self.assertRaises(artex.VersionNotAllowed):
                artex.check_version({'version': v}, ['0.7.2'])

    def test_health_carries_version_with_session(self):
        self.assertEqual(self.client.health()['version'], '0.7.2')
        # ARTEX answers an expired session on /api/health with 200 and no version.
        self.fake.revoke_tokens()
        self.assertEqual(self.client.health()['version'], '0.7.2')
        self.assertEqual(self.fake.logins(), 2)

    def test_findings_paging_and_list_rows(self):
        self.fake.set_findings(*({'finding_id': str(100 + i), 'report': 'r'} for i in range(1, 251)))
        rows = self.client.list_findings('42')
        self.assertEqual(len(rows), 250)
        self.assertNotIn('report', rows[0])
        self.assertEqual(self.client.get_finding('101')['report'], 'r')

    def test_activity_cursor_and_intents(self):
        self.fake.add_activity({'intent_id': '7', 'kind': 'text'}, {'intent_id': '8', 'kind': 'text'})
        items, cursor = self.client.activity('42', 0)
        self.assertEqual(([a['seq'] for a in items], cursor), ([1, 2], 2))
        self.assertEqual(self.client.activity('42', 2), ([], 2))
        self.fake.set_intent('7', 'paused')
        self.assertEqual(self.client.intent_state('42', '7'), ('paused', True))
        self.assertEqual(self.client.intent_state('42', '6'), ('', False))

    def test_answer_operator_needs_a_paused_intent(self):
        self.fake.set_intent('7', 'running')
        with self.assertRaises(artex.APIError) as cm:
            self.client.answer_operator('42', '7', 'hi', 'board-1')
        self.assertEqual(cm.exception.status, 409)
        self.fake.set_intent('7', 'paused')
        self.client.answer_operator('42', '7', 'hi', 'board-1')
        self.assertEqual(self.fake.messages(), ['7:hi'])
        with self.assertRaises(artex.ArtexError):
            self.client.answer_operator('42', '7', 'hi', 'bad id with spaces')

    def test_export_and_report(self):
        import io
        from artex.fake import evidence_bytes
        self.fake.set_findings({'finding_id': '101', 'evidence_version': 3})
        buf = io.BytesIO()
        self.assertEqual(self.client.export_evidence('101', buf), len(evidence_bytes('101', 3)))
        self.assertEqual(buf.getvalue(), evidence_bytes('101', 3))
        self.assertIn('task 42', self.client.task_report('42'))

    def test_definite(self):
        for status, want in ((400, True), (409, True), (500, False), (502, False), (503, True), (504, False)):
            self.assertIs(artex.definite(artex.APIError('POST', '/api/tasks', status, 'x')), want, status)
        self.assertFalse(artex.definite(artex.ArtexError('network')))


class MalformedReplyTests(SimpleTestCase):
    def setUp(self):
        self.fake = FakeArtex().start()
        self.addCleanup(self.fake.stop)
        self.client = self.fake.client()

    def test_replies_of_the_wrong_shape_are_artex_errors(self):
        for body in ('[1, 2]', '"text"', '[' * 400000, '{"items": [], "cursor": 1e999}', '{"items": "x"}'):
            self.fake.overrides['GET /api/tasks/42'] = lambda r, b=body: (200, b)
            self.fake.overrides['GET /api/exploration/activity'] = lambda r, b=body: (200, b)
            with self.subTest(body=body[:20]), self.assertRaises(artex.ArtexError):
                self.client.get_task('42') if body.startswith(('[', '"')) else self.client.activity('42', 0)

    def test_a_reply_cut_off_is_an_artex_error(self):
        class Cut(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                self.wfile.write(b'ff\r\n{"id"')
                self.wfile.flush()

            def log_message(self, *a):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), Cut)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        c = artex.Client(f'http://127.0.0.1:{server.server_port}', 'pw', timeout=2)
        c._token, c._issued = 'tok', c._now()
        with self.assertRaises(artex.ArtexError):
            c.get_task('42')
