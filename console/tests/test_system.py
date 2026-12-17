# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.core.files.uploadedfile import SimpleUploadedFile

from .base import PASSWORD, ConsoleTestCase


class SystemTests(ConsoleTestCase):
    def test_collections_render_and_need_manage_system_to_change(self):
        self.stub('GET /api/mcp', {'servers': [{'id': 3, 'name': 'nuclei', 'transport': 'stdio'}]})
        self.assertContains(self.client.get(self.url('system', 'mcp')), 'nuclei')
        seen = self.stub('POST /api/mcp/3/refresh', {'ok': True})
        self.client.post(self.url('system_action', 'mcp', '3', 'refresh'))
        self.assertEqual(len(seen), 1)
        self.assertTrue(self.entries('system.mcp.refresh'))
        self.user('view_console')
        self.assertEqual(self.client.post(self.url('system_action', 'mcp', '3', 'refresh')).status_code, 403)

    def test_unknown_collection_is_not_found(self):
        self.assertEqual(self.client.get(self.url('system', 'nope')).status_code, 404)

    def test_turning_on_an_interactive_shell_is_a_guardrail_change(self):
        self.stub('GET /api/agents', {'agents': [{'key': 'worker', 'name': 'Worker', 'interactive_shell': False}]})
        seen = self.stub('PUT /api/agents/worker/config', {'ok': True})
        self.client.post(self.url('system_edit', 'agents', 'worker'), {'data': '{"interactive_shell": true}'})
        self.assertEqual(seen, [])
        self.client.post(self.url('system_edit', 'agents', 'worker'),
                         {'data': '{"interactive_shell": true}', 'reason': 'lab box', 'current_password': PASSWORD})
        self.assertEqual(seen, [{'interactive_shell': True}])
        self.assertTrue(self.entries('guardrail.system.agents.save'))

    def test_a_harmless_agent_change_needs_no_reason(self):
        self.stub('GET /api/agents', {'agents': [{'key': 'worker', 'interactive_shell': True}]})
        seen = self.stub('PUT /api/agents/worker/config', {'ok': True})
        self.client.post(self.url('system_edit', 'agents', 'worker'), {'data': '{"max_turns": 5}'})
        self.assertEqual(seen, [{'max_turns': 5}])

    def test_enabling_a_chat_bridge_is_a_guardrail_change(self):
        self.stub('GET /api/chat-bridges', [{'kind': 'telegram', 'enabled': False}])
        seen = self.stub('PUT /api/chat-bridges/telegram', {'ok': True})
        self.client.post(self.url('system_edit', 'chat-bridges', 'telegram'), {'data': '{"enabled": true}'})
        self.assertEqual(seen, [])

    def test_settings_saved_through_json(self):
        self.stub('GET /api/settings', {'workers': 2, 'brave_key_set': True})
        self.assertContains(self.client.get(self.url('setting', 'general')), 'brave_key_set')
        seen = self.stub('PUT /api/settings', {'workers': 3})
        self.client.post(self.url('setting', 'general'), {'data': '{"workers": 3}'})
        self.assertEqual(seen, [{'workers': 3}])
        self.assertTrue(self.entries('system.settings.general'))

    def test_triggers_are_audited(self):
        seen = self.stub('POST /api/agents/worker/triggers', {'id': 1})
        self.client.post(self.url('trigger_add', 'worker'), {'data': '{"kind": "interval", "enabled": false}'})
        self.assertEqual(seen, [{'kind': 'interval', 'enabled': False}])
        self.assertTrue(self.entries('system.trigger.create'))

    def test_skill_upload_is_audited_by_hash(self):
        seen = []
        self.fake.overrides['POST /api/skills/upload'] = lambda r: (seen.append(1), (200, {'ok': True}))[1]
        self.client.post(self.url('skill_upload'), {'file': SimpleUploadedFile('s.zip', b'PK..')})
        self.assertEqual(seen, [1])
        self.assertIn('sha256', self.entries('system.skills.upload')[0]['detail'])

    def test_browser_is_status_only(self):
        self.stub('GET /api/browser/status', {'running': False})
        self.assertContains(self.client.get(self.url('browser')), 'running')


class ConversationTests(ConsoleTestCase):
    def test_an_ungated_conversation_needs_the_guardrail_flow(self):
        seen = self.stub('POST /api/conversations', {'id': 5})
        self.client.post(self.url('conversation_start'), {'agent_key': 'main', 'title': 'Recon'})
        self.assertEqual(seen, [])
        self.client.post(self.url('conversation_start'), {'agent_key': 'main', 'title': 'Recon', 'reason': 'lab',
                                                          'current_password': PASSWORD})
        self.assertEqual(seen[0]['target_gate'], False)
        self.assertTrue(self.entries('guardrail.conversation.create.ungated'))
        self.client.post(self.url('conversation_start'), {'agent_key': 'main', 'title': 'x', 'target_gate': 'on'})
        self.assertEqual(seen[1]['target_gate'], True)

    def test_feed_cursor_follows_the_last_message(self):
        self.stub('GET /api/conversations/5/messages', {'items': [{'seq': 7, 'summary': 'hi\x1b[31m'}]})
        r = self.client.get(self.url('conversation_feed', '5') + '?since=3').json()
        self.assertEqual(r['cursor'], 7)
        self.assertNotIn('\x1b', r['items'][0]['summary'])

    def test_turning_the_gate_off_needs_a_reason(self):
        seen = self.stub('PATCH /api/conversations/5', {'ok': True})
        self.client.post(self.url('conversation_gate', '5', 'off'), {})
        self.assertEqual(seen, [])
        self.client.post(self.url('conversation_gate', '5', 'off'), {'reason': 'lab', 'current_password': PASSWORD})
        self.assertEqual(seen, [{'target_gate': False}])


class PageSmokeTests(ConsoleTestCase):
    def test_every_page_renders_even_when_artex_says_nothing(self):
        pages = [('system_index',), ('system', 'agents'), ('system', 'tools'), ('system', 'skills'),
                 ('system', 'notify'), ('system', 'chat-bridges'), ('system', 'proxy-pool'),
                 ('system', 'task-templates'), ('setting', 'general'), ('setting', 'dnslog'), ('agent', 'main'),
                 ('deliveries',), ('sync',), ('browser',), ('conversations',), ('conversation', '1'),
                 ('traffic',), ('traffic_rules',), ('assets',), ('companies',), ('workspace',), ('commands',),
                 ('llm_records',), ('logs',), ('system_add', 'mcp'), ('company_add',), ('replay',),
                 ('conversation_start',), ('skill_upload',), ('agent_part', 'main', 'wrapup')]
        for p in pages:
            with self.subTest(page=p):
                r = self.client.get(self.url(*p))
                self.assertEqual(r.status_code, 404 if p[0] == 'agent_part' else 200, p)
