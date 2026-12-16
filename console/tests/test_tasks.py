# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from .base import PASSWORD, ConsoleTestCase

TASK = {'id': '77', 'name': '<b>loose</b>', 'description': 'd', 'status': 'running', 'turbo': True,
        'target_gate': False, 'pinned': False, 'created_unix': 1, 'findings': {}, 'tokens': {}}


class TaskListTests(ConsoleTestCase):
    def test_list_shows_loose_guardrails_inertly(self):
        self.stub('GET /api/tasks', {'tasks': [TASK]})
        self.stub('GET /api/task-categories', {'categories': []})
        r = self.client.get(self.url('tasks'))
        self.assertContains(r, '&lt;b&gt;loose&lt;/b&gt;')
        self.assertContains(r, 'turbo on')
        self.assertContains(r, 'target gate off')

    def test_bulk_pause_uses_the_batch_route_and_is_audited(self):
        seen = self.stub('POST /api/tasks/control/batch', {'items': []})
        self.client.post(self.url('task_bulk'), {'action': 'pause', 'pk': ['77', '78']})
        self.assertEqual(seen, [{'task_ids': ['77', '78'], 'action': 'pause'}])
        self.assertEqual([e['phase'] for e in self.entries('task.batch.pause')], ['attempt', 'ok'])

    def test_bad_ids_are_refused_before_artex(self):
        seen = self.stub('POST /api/tasks/control/batch', {'items': []})
        self.client.post(self.url('task_bulk'), {'action': 'pause', 'pk': ['../x']})
        self.assertEqual(seen, [])

    def test_needs_manage_permission(self):
        self.user('view_console')
        self.assertEqual(self.client.post(self.url('task_bulk'), {'action': 'pause', 'pk': ['77']}).status_code, 403)


class GuardrailTests(ConsoleTestCase):
    def test_turbo_off_is_ordinary_but_on_needs_reason_and_password(self):
        seen = self.stub('PATCH /api/tasks/77', {'id': '77'})
        self.client.post(self.url('task_do', '77', 'turbo-off'))
        self.assertEqual(seen, [{'turbo': False}])
        self.client.post(self.url('loosen', '77', 'turbo-on'), {'reason': 'lab target', 'current_password': 'wrong'})
        self.assertEqual(len(seen), 1)
        self.client.post(self.url('loosen', '77', 'turbo-on'), {'reason': 'lab target',
                                                               'current_password': PASSWORD})
        self.assertEqual(seen[1], {'turbo': True})
        e = self.entries('guardrail.task.loosen')
        self.assertEqual(e[0]['detail']['reason'], 'lab target')

    def test_weakening_needs_its_own_permission(self):
        self.user('view_console', 'manage_tasks')
        self.assertEqual(self.client.get(self.url('loosen', '77', 'gate-off')).status_code, 403)

    def test_clearing_the_timeout_is_a_guardrail_change(self):
        seen = self.stub('DELETE /api/tasks/77/timeout', {'ok': True})
        self.client.post(self.url('loosen', '77', 'timeout-off'), {'reason': 'long scan',
                                                                  'current_password': PASSWORD})
        self.assertEqual(len(seen), 1)
        self.assertTrue(self.entries('guardrail.task.timeout.clear'))


class RunOwnedTaskTests(ConsoleTestCase):
    def setUp(self):
        super().setUp()
        self.run = self.active_run()

    def test_scope_inside_the_engagement_is_added_and_outside_is_refused(self):
        seen = self.stub('POST /api/tasks/42/scope', {'id': 1})
        self.client.post(self.url('scope_add', '42'), {'kind': 'subdomain', 'value': 'api.example.test', 'note': ''})
        self.client.post(self.url('scope_add', '42'), {'kind': 'root_domain', 'value': 'evil.test', 'note': ''})
        self.assertEqual(seen, [{'kind': 'subdomain', 'value': 'api.example.test'}])

    def test_allow_rule_outside_the_engagement_is_refused(self):
        seen = self.stub('POST /api/tasks/42/intercept-rules', {'id': 1})
        self.client.post(self.url('task_rule_add', '42'), {'action': 'allow', 'kind': 'exact_domain',
                                                      'pattern': 'evil.test', 'note': ''})
        self.client.post(self.url('task_rule_add', '42'), {'action': 'block', 'kind': 'exact_domain',
                                                      'pattern': 'evil.test', 'note': ''})
        self.assertEqual([s['action'] for s in seen], ['block'])

    def test_a_run_task_is_not_renamed_or_deleted(self):
        patched = self.stub('PATCH /api/tasks/42', {})
        deleted = self.stub('DELETE /api/tasks/42', {})
        self.client.post(self.url('task_do', '42', 'rename'), {'name': 'other'})
        self.client.post(self.url('task_delete', '42'), {'delete_findings': 'on'})
        self.assertEqual((patched, deleted), ([], []))


class UnownedTaskTests(ConsoleTestCase):
    def test_scope_needs_the_guardrail_flow(self):
        seen = self.stub('POST /api/tasks/77/scope', {'id': 1})
        row = {'kind': 'root_domain', 'value': 'lab.test', 'note': ''}
        self.client.post(self.url('scope_add', '77'), row)
        self.assertEqual(seen, [])
        self.client.post(self.url('scope_add', '77'), {**row, 'reason': 'own lab', 'current_password': PASSWORD})
        self.assertEqual(seen, [{'kind': 'root_domain', 'value': 'lab.test'}])
        self.assertTrue(self.entries('guardrail.task.scope.add'))

    def test_delete_sends_the_chosen_options(self):
        seen = self.stub('DELETE /api/tasks/77', {'ok': True})
        self.client.post(self.url('task_delete', '77'), {'delete_findings': 'on'})
        self.assertEqual(seen[0]['delete_findings'], True)
        self.assertEqual(seen[0]['delete_assets'], False)


class SessionTests(ConsoleTestCase):
    def test_feed_returns_clean_entries_and_the_cursor(self):
        self.stub('GET /api/exploration/activity', {'items': [
            {'seq': 5, 'worker': 'w\x1b[31m', 'kind': 'tool', 'summary': 'ran ‮nmap', 'detail': '<x>'}],
            'cursor': 5})
        r = self.client.get(self.url('task_activity', '77') + '?since=2').json()
        self.assertEqual(r['cursor'], 5)
        self.assertNotIn('\x1b', r['items'][0]['worker'])
        self.assertNotIn('‮', r['items'][0]['summary'])

    def test_chat_needs_use_chat_and_is_audited(self):
        seen = self.stub('POST /api/chat', {'reply': 'ok', 'mode': 'chat'})
        self.client.post(self.url('task_chat', '77'), {'message': 'focus on /admin'})
        self.assertEqual(seen[0]['message'], 'focus on /admin')
        self.assertTrue(self.entries('task.chat'))
        self.user('view_console')
        self.assertEqual(self.client.post(self.url('task_chat', '77'), {'message': 'x'}).status_code, 403)

    def test_detail_page_renders(self):
        self.stub('GET /api/tasks/77', TASK)
        for route, body in (('goals', {'goals': [{'id': '1', 'text': 'find sqli', 'state': 'open'}]}),
                            ('constraints', {'constraints': []}), ('scope', {'scope': [], 'egress': []}),
                            ('intercept-rules', {'rules': []})):
            self.stub(f'GET /api/tasks/77/{route}', body)
        self.stub('GET /api/exploration/intents', {'items': [{'id': '3', 'state': 'blocked', 'type': 'intent'}]})
        r = self.client.get(self.url('task', '77'))
        self.assertContains(r, 'find sqli')
        self.assertContains(r, 'Turn turbo off')
