# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import base64

from django.core.files.uploadedfile import SimpleUploadedFile

from .base import PASSWORD, ConsoleTestCase


class TrafficTests(ConsoleTestCase):
    def test_replay_only_inside_an_open_engagement(self):
        seen = self.stub('POST /api/traffic/replay', {'status': 200, 'raw': 'HTTP/1.1 200 OK', 'duration_ms': 3})
        self.client.post(self.url('replay'), {'method': 'POST', 'url': 'https://evil.test/x', 'headers': '',
                                              'body': '', 'apply_rules': 'on'})
        self.assertEqual(seen, [])
        r = self.client.post(self.url('replay'), {'method': 'POST', 'url': 'https://app.example.test/login',
                                                  'headers': 'X-Test: 1', 'body': 'a=1', 'apply_rules': 'on'})
        self.assertEqual(base64.b64decode(seen[0]['body']), b'a=1')
        self.assertEqual(seen[0]['headers'], [{'name': 'X-Test', 'value': '1'}])
        self.assertContains(r, 'HTTP/1.1 200 OK')
        e = self.entries('traffic.replay')[0]['detail']
        self.assertIn(e['engagement'], ('acme', 'acme-2026', 'other-2026'))

    def test_replay_needs_its_own_permission(self):
        self.user('view_console', 'view_raw', 'manage_traffic')
        self.assertEqual(self.client.get(self.url('replay')).status_code, 403)

    def test_an_exchange_is_raw_and_its_reading_is_audited(self):
        self.stub('GET /api/traffic/exchange', {'req': {'method': 'GET', 'url': 'https://app.example.test/'},
                                                'resp': {'body': 'Set-Cookie: sid=1'}})
        r = self.client.get(self.url('exchange', '9'))
        self.assertContains(r, 'sid=1')
        self.assertTrue(self.entries('raw.traffic.exchange'))
        self.user('view_console')
        self.assertEqual(self.client.get(self.url('exchange', '9')).status_code, 403)

    def test_har_import_is_audited_by_hash(self):
        seen = []
        self.fake.overrides['POST /api/traffic/import/har'] = lambda r: (seen.append(r.body), (200, {'imported': 1}))[1]
        self.client.post(self.url('traffic_import'), {'har': SimpleUploadedFile('a.har', b'{"log":{}}')})
        self.assertEqual(seen, ['{"log":{}}'])
        self.assertIn('sha256', self.entries('traffic.import')[0]['detail'])


class AssetTests(ConsoleTestCase):
    def test_asset_secrets_are_masked(self):
        self.stub('GET /api/assets', {'total': 1, 'assets': [
            {'id': 1, 'type': 'url', 'url': 'https://app.example.test',
             'auth': [{'type': 'basic', 'username': 'admin', 'password': 'hunter2', 'token': 'tok-123'}]}]})
        self.stub('GET /api/assets/counts', {'url': 1})
        r = self.client.get(self.url('assets'))
        self.assertNotContains(r, 'hunter2')
        self.assertNotContains(r, 'tok-123')
        self.assertContains(r, '1 stored')

    def test_company_scope_outside_engagements_needs_the_guardrail_flow(self):
        seen = self.stub('POST /api/companies/3/scope', {'added': 1})
        self.client.post(self.url('company_scope', '3'), {'scope': 'domain api.example.test'})
        self.assertEqual(len(seen), 1)
        self.client.post(self.url('company_scope', '3'), {'scope': 'domain other.test'})
        self.assertEqual(len(seen), 1)
        self.client.post(self.url('company_scope', '3'), {'scope': 'keyword acme', 'reason': 'osint only',
                                                          'current_password': PASSWORD})
        self.assertEqual(seen[1]['scope'], [{'kind': 'keyword', 'value': 'acme'}])
        self.assertTrue(self.entries('guardrail.company.scope'))


class WorkspaceTests(ConsoleTestCase):
    def test_reading_is_raw_and_writing_needs_its_permission(self):
        self.stub('GET /api/workspace/read', {'path': 'loot/creds.txt', 'size': 5, 'binary': False,
                                              'content': 'admin:pw'})
        r = self.client.get(self.url('workspace_file') + '?path=loot/creds.txt')
        self.assertContains(r, 'admin:pw')
        self.assertTrue(self.entries('raw.workspace.read'))
        self.stub('GET /api/workspace/list', lambda req: {'path': req.params().get('path', ''), 'entries': []})
        seen = self.stub('POST /api/workspace/write', {'ok': True})
        self.client.post(self.url('workspace_edit'), {'path': 'notes.txt', 'content': 'hi'})
        self.assertEqual(seen, [{'path': 'notes.txt', 'content': 'hi'}])
        self.user('view_console', 'view_raw')
        self.assertEqual(self.client.post(self.url('workspace_edit'), {'path': 'x', 'content': ''}).status_code, 403)

    def test_paths_that_climb_out_are_refused(self):
        seen = self.stub('GET /api/workspace/read', {'content': 'x'})
        self.client.get(self.url('workspace_file') + '?path=../etc/passwd')
        self.assertEqual(seen, [])


class RecordTests(ConsoleTestCase):
    def test_llm_list_drops_bodies_and_detail_is_audited(self):
        self.stub('GET /api/llm/records', {'total': 1, 'records': [
            {'id': 4, 'model': 'm', 'request_body': 'SECRET PROMPT', 'response_body': 'r'}]})
        self.assertNotContains(self.client.get(self.url('llm_records')), 'SECRET PROMPT')
        self.stub('GET /api/llm/records/4', {'id': 4, 'request_body': 'SECRET PROMPT', 'response_body': 'r'})
        self.assertContains(self.client.get(self.url('llm_record', '4')), 'SECRET PROMPT')
        self.assertTrue(self.entries('raw.llm.record'))


class TrafficRuleTests(ConsoleTestCase):
    def test_rules_page_and_saving_a_hook(self):
        self.stub('GET /api/traffic/rewrite-rules', {'rules': [{'id': 1, 'name': 'strip', 'enabled': True,
                                                                'phase': 'request'}]})
        self.stub('GET /api/traffic/hooks', {'hooks': [], 'enabled_by_env': False})
        self.assertContains(self.client.get(self.url('traffic_rules')), 'strip')
        seen = self.stub('POST /api/traffic/hooks', {'id': 2})
        self.client.post(self.url('traffic_rule_add', 'hook'), {'data': '{"name": "h", "enabled": false}'})
        self.assertEqual(seen, [{'name': 'h', 'enabled': False}])
        self.assertTrue(self.entries('traffic.hook.save'))
