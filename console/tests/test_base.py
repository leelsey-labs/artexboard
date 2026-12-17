# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import io

from artex.client import multipart

from .base import ConsoleTestCase


class ClientTests(ConsoleTestCase):
    def test_call_drops_unset_query_values_and_sends_booleans_as_words(self):
        seen = self.stub('GET /api/things', {'ok': True})
        self.assertEqual(self.fake.client().call('GET', ['things'], {'a': None, 'b': '', 'c': True, 'd': 3}),
                         {'ok': True})
        self.assertEqual(seen, [{'c': 'true', 'd': '3'}])

    def test_send_uploads_raw_bytes_with_its_content_type(self):
        body, ctype = multipart({'overwrite': 'true'}, {'file': ('skill.zip', b'PK\x03\x04')})
        got = []

        def handler(req):
            got.append((req.headers.get('Content-Type'), req.body))
            return 200, {'ok': True}
        self.fake.overrides['POST /api/skills/upload'] = handler
        self.fake.client().send('POST', ['skills', 'upload'], body, ctype)
        self.assertTrue(got[0][0].startswith('multipart/form-data; boundary=artexboard-'))
        self.assertIn('filename="skill.zip"', got[0][1])

    def test_download_returns_size_and_headers(self):
        self.fake.overrides['GET /api/traffic/export/har'] = lambda r: (200, '{"log":{}}', {'X-ARTEX-HAR-Exported': '3'})
        out = io.BytesIO()
        n, headers = self.fake.client().download(['traffic', 'export', 'har'], out)
        self.assertEqual((n, out.getvalue(), headers['x-artex-har-exported']), (10, b'{"log":{}}', '3'))

    def test_multipart_refuses_quotes_in_names(self):
        with self.assertRaises(Exception):
            multipart(files={'file': ('a".zip', b'')})


class IndexTests(ConsoleTestCase):
    def test_index_shows_version_and_posture_warning(self):
        self.stub('GET /api/stats', {'tasks': 3})
        self.stub('GET /api/target-gate/posture', {'ungated_unfinished_tasks': 2, 'turbo_unfinished_tasks': 1})
        r = self.client.get(self.url('index'))
        self.assertContains(r, '0.7.2')
        self.assertContains(r, 'without the target gate')

    def test_index_shows_token_use_by_profile_and_day(self):
        self.stub('GET /api/stats', {})
        self.stub('GET /api/target-gate/posture', {})
        self.stub('GET /api/tokens/usage', {
            'by_profile': [{'profile_name': 'claude<b>', 'calls': 4, 'input_tokens': 100, 'output_tokens': 20,
                            'cost_eur': 1.5}],
            'daily': [{'profile_name': 'a', 'date': '2026-12-16', 'input_tokens': 60, 'output_tokens': 10},
                      {'profile_name': 'b', 'date': '2026-12-16', 'input_tokens': 40, 'output_tokens': 10}]})
        r = self.client.get(self.url('index'))
        self.assertContains(r, 'claude&lt;b&gt;')
        self.assertContains(r, 'about €1.5')
        self.assertContains(r, '100 in, 20 out')

    def test_needs_view_permission(self):
        self.user()
        self.assertEqual(self.client.get(self.url('index')).status_code, 403)
        self.user('view_console')
        self.stub('GET /api/stats', {})
        self.stub('GET /api/target-gate/posture', {})
        self.assertEqual(self.client.get(self.url('index')).status_code, 200)
