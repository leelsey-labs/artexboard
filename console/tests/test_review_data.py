# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from .base import ConsoleTestCase


class DataReviewTests(ConsoleTestCase):
    def test_editing_shows_a_file_only_with_view_raw(self):
        self.stub('GET /api/workspace/read', {'path': 'a.txt', 'size': 6, 'binary': False, 'content': 'SECRET'})
        self.user('view_console', 'write_workspace')
        r = self.client.get(self.url('workspace_edit') + '?path=a.txt')
        self.assertNotContains(r, 'SECRET')
        self.assertFalse(self.entries('raw.workspace.read'))
        self.user('view_console', 'write_workspace', 'view_raw')
        self.assertContains(self.client.get(self.url('workspace_edit') + '?path=a.txt'), 'SECRET')

    def test_lists_ask_artex_for_its_first_page(self):
        traffic = self.stub('GET /api/traffic', {'exchanges': [], 'total': 0})
        llm = self.stub('GET /api/llm/records', {'records': [], 'total': 0})
        commands = self.stub('GET /api/commands', {'commands': [], 'total': 0})
        self.client.get(self.url('traffic'))
        self.client.get(self.url('llm_records'))
        self.client.get(self.url('commands') + '?page=2')
        self.assertEqual((traffic[0]['page'], llm[0]['page'], commands[0]['page']), ('0', '0', '1'))

    def test_failed_downloads_are_messages(self):
        self.stub('GET /api/workspace/download', {'error': 'not found'}, status=404)
        self.stub('GET /api/traffic/export/har', {'error': 'traffic store unavailable'}, status=503)
        for url in (self.url('workspace_download') + '?path=missing.txt',
                    self.url('workspace_download') + '?path=../etc/passwd', self.url('traffic_export')):
            self.assertEqual(self.client.get(url).status_code, 302, url)


class SystemReviewTests(ConsoleTestCase):
    def test_a_custom_tool_is_saved_on_its_own_route(self):
        self.stub('GET /api/tools', {'tools': [{'key': 'mine', 'system': False, 'kind': 'script'},
                                               {'key': 'bash', 'system': True, 'kind': 'builtin'}]})
        custom = self.stub('PUT /api/tools/custom/mine', {'ok': True})
        system = self.stub('PUT /api/tools/bash', {'ok': True})
        self.client.post(self.url('system_edit', 'tools', 'mine'), {'data': '{"kind": "script", "exec": {}}'})
        self.client.post(self.url('system_edit', 'tools', 'bash'), {'data': '{"enabled": true}'})
        self.assertEqual((len(custom), len(system)), (1, 1))

    def test_sync_status_shows_without_projects(self):
        self.stub('GET /api/sync/scopesentry/status', {'configured': False})
        self.stub('GET /api/sync/scopesentry/projects', {'error': 'not configured'}, status=502)
        r = self.client.get(self.url('sync'))
        self.assertContains(r, 'configured')
        self.assertContains(r, 'projects_error')

    def test_non_ascii_skill_names_are_keys(self):
        from artex.client import ArtexError

        from ..services.system import key
        self.assertEqual(key('스킬'), '스킬')
        for bad in ('a/b', '..x', '.hidden', 'a b'):
            with self.assertRaises(ArtexError, msg=bad):
                key(bad)

    def test_token_totals_are_not_called_thirty_days(self):
        self.stub('GET /api/tokens/usage', {'by_profile': [], 'daily': []})
        r = self.client.get(self.url('index'))
        self.assertContains(r, 'in all, archived tasks included')


class AssetMaskTests(ConsoleTestCase):
    def test_every_login_value_is_hidden(self):
        from ..services import data
        self.stub('GET /api/assets', {'total': 1, 'assets': [{'id': 1, 'auth': [
            {'type': 'bearer', 'value': 'Bearer LEAK1'}, {'passwd': 'LEAK2'}, 'LEAK3']}]})
        out = repr(data.assets())
        self.assertNotIn('LEAK', out)
