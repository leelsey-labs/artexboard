# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.urls import reverse

from runs.services import tool_input_sha256
from runs.tests.base import open_engagement

from .base import PASSWORD, ConsoleTestCase
from .test_intercept import CONFIRM, DENY

TASK = {'id': '77', 'name': 'x', 'description': '', 'status': 'running', 'turbo': False, 'target_gate': True,
        'pinned': False, 'created_unix': 1, 'findings': {}, 'tokens': {}}


class ScopeTests(ConsoleTestCase):
    def test_root_domain_is_checked_as_artex_stores_it(self):
        self.active_run()
        open_engagement('acme', scope=[{'kind': 'domain', 'value': 'app.example.test'}])
        seen = self.stub('POST /api/tasks/42/scope', {'id': 1})
        self.client.post(self.url('scope_add', '42'), {'kind': 'root_domain', 'value': 'app.example.test'})
        self.assertEqual(seen, [])  # ARTEX would keep example.test
        self.client.post(self.url('scope_add', '42'), {'kind': 'subdomain', 'value': 'app.example.test'})
        self.assertEqual(seen, [{'kind': 'subdomain', 'value': 'app.example.test'}])

    def test_scope_rows_show_artex_fields(self):
        self.stub('GET /api/tasks/77', TASK)
        for route, body in (('goals', {'goals': []}), ('constraints', {'constraints': []}),
                            ('scope', {'scope': [{'id': 1, 'kind': 'root_domain', 'domain': 'lab.test'},
                                                 {'id': 2, 'kind': 'cidr', 'net': '10.0.0.0/24'}], 'egress': []}),
                            ('intercept-rules', {'rules': []})):
            self.stub(f'GET /api/tasks/77/{route}', body)
        self.stub('GET /api/exploration/intents', {'items': []})
        r = self.client.get(self.url('task', '77'))
        self.assertContains(r, 'lab.test')
        self.assertContains(r, '10.0.0.0/24')


class ArchiveTests(ConsoleTestCase):
    def test_a_run_tasks_archive_is_not_deleted(self):
        self.active_run()
        self.stub('GET /api/task-archives/5', {'id': 5, 'task_id': 42})
        self.stub('GET /api/task-archives/6', {'id': 6, 'task_id': 77})
        seen = self.stub('POST /api/task-archives/delete/batch', {'results': []})
        self.client.post(self.url('archive_bulk'), {'action': 'delete', 'pk': ['5']})
        self.assertEqual(seen, [])
        self.client.post(self.url('archive_bulk'), {'action': 'delete', 'pk': ['6']})
        self.assertEqual(seen, [{'archive_ids': [6]}])


class BulkTests(ConsoleTestCase):
    def test_resume_planning_goes_task_by_task_and_reports_failures(self):
        one = self.stub('POST /api/tasks/77/control', {'ok': True})
        two = self.stub('POST /api/tasks/78/control', {'error': 'not running'}, status=400)
        r = self.client.post(self.url('task_bulk'), {'action': 'resume_planning', 'pk': ['77', '78']}, follow=True)
        self.assertEqual((one, len(two)), ([{'action': 'resume_planning'}], 1))
        self.assertContains(r, '1 of 2 failed')
        self.assertContains(r, 'Resumed planning for 1 task(s).')

    def test_batch_limit_is_artexs(self):
        seen = self.stub('POST /api/tasks/control/batch', {'items': []})
        self.client.post(self.url('task_bulk'), {'action': 'pause', 'pk': [str(i) for i in range(1, 102)]})
        self.assertEqual(seen, [])

    def test_intent_filter_with_a_slash_does_not_break_the_page(self):
        self.stub('GET /api/tasks/77', TASK)
        self.assertEqual(self.client.get(self.url('task_sessions', '77') + '?intent=a/b').status_code, 200)

    def test_accepted_chat_says_so(self):
        self.stub('POST /api/chat', {'status': 'accepted', 'mode': 'llm'}, status=202)
        r = self.client.post(self.url('task_chat', '77'), {'message': 'hi'}, follow=True)
        self.assertContains(r, 'its reply appears in the transcript')

    def test_empty_name_is_refused_here(self):
        seen = self.stub('PATCH /api/tasks/77', {})
        self.client.post(self.url('task_do', '77', 'rename'), {'name': ''})
        self.assertEqual(seen, [])


class ApprovalTests(ConsoleTestCase):
    def test_bulk_allow_needs_the_hash_and_checks_length_itself(self):
        long = {'id': 9, 'task_id': '42', 'tool_name': 'Bash', 'tool_input': {'command': 'x' * 70000}}
        short = {'id': 8, 'task_id': '42', 'tool_name': 'Bash', 'tool_input': {'command': 'id'}}
        self.stub('GET /api/intercept/pending', {'pending': [long, short]})
        nine = self.stub('POST /api/intercept/pending/9/decide', {'ok': True})
        eight = self.stub('POST /api/intercept/pending/8/decide', {'ok': True})
        self.client.post(reverse('runs:approvals_bulk'), {'decision': 'allow', 'pick': [
            f'9:{tool_input_sha256(long)}', '8']})
        self.assertEqual((nine, eight), ([], []))

    def test_changing_what_a_deny_rule_matches_is_a_guardrail_change(self):
        self.stub('GET /api/intercept/rules', {'rules': [DENY]})
        seen = self.stub('PUT /api/intercept/rules/5', {'id': 5})
        body = {**{k: str(v) for k, v in DENY.items() if k != 'id'}, 'enabled': 'on', 'match_type': 'regex',
                'timeout_enabled': ''}
        self.client.post(reverse('console:rule_edit', args=['5']), body)
        self.assertEqual(seen, [])
        self.client.post(reverse('console:rule_edit', args=['5']), {**body, **CONFIRM})
        self.assertEqual(len(seen), 1)
        self.client.post(reverse('console:rule_edit', args=['5']), {**body, 'match_type': 'string',
                                                                    'name': 'renamed'})
        self.assertEqual(len(seen), 2)  # a new name alone is an ordinary change

    def test_a_bad_exemption_port_is_a_message(self):
        self.stub('GET /api/target-gate/exemptions', {'exemptions': []})
        r = self.client.post(reverse('console:exemptions'), {'data': json.dumps([{'host': 'a.test', 'port': 'x'}]),
                                                             'reason': 'r', 'current_password': PASSWORD})
        self.assertLess(r.status_code, 500)


class ThirdReviewTests(ConsoleTestCase):
    def test_scope_values_artex_would_split_are_refused(self):
        self.active_run()
        open_engagement('acme', scope=[{'kind': 'domain', 'value': 'example.test'}])
        seen = self.stub('POST /api/tasks/42/scope', {'id': 1})
        for kind, value in (('subdomain', 'evil.com:x.example.test'), ('root_domain', '[evil.com]:x.example.test'),
                            ('subdomain', '[evil.com]:x.example.test'), ('root_domain', 'evil.com:x.example.test')):
            self.client.post(self.url('scope_add', '42'), {'kind': kind, 'value': value})
        self.assertEqual(seen, [])

    def test_case_variant_keys_are_refused(self):
        self.stub('GET /api/target-gate/exemptions', {'exemptions': [{'host': 'old.example', 'port': 443}]})
        put = self.stub('PUT /api/target-gate/exemptions', {'exemptions': []})
        row = {'host': 'old.example', 'Host': 'evil.example', 'port': 443}
        self.client.post(reverse('console:exemptions'), {'data': json.dumps([row]), **CONFIRM})
        self.stub('GET /api/intercept/judge', {'enabled': False})
        judge = self.stub('PUT /api/intercept/judge', {})
        self.client.post(reverse('console:judge'), {'data': json.dumps({'enabled': False, 'Enabled': True}),
                                                    **CONFIRM})
        self.assertEqual((put, judge), ([], []))

    def test_renaming_a_built_in_rule_and_outranking_a_deny_are_guardrail_changes(self):
        builtin = {**DENY, 'name': '[built-in] no rm', 'priority': 5}
        self.stub('GET /api/intercept/rules', {'rules': [builtin]})
        put = self.stub('PUT /api/intercept/rules/5', {'id': 5})
        body = {**{k: str(v) for k, v in builtin.items() if k != 'id'}, 'enabled': 'on', 'timeout_enabled': '',
                'name': 'no rm'}
        self.client.post(reverse('console:rule_edit', args=['5']), body)
        self.assertEqual(put, [])
        post = self.stub('POST /api/intercept/rules', {'id': 9})
        ask = {'name': 'r', 'enabled': 'on', 'priority': '9', 'match_target': 'tool_input', 'match_type': 'string',
               'pattern': 'rm', 'action': 'ask', 'message': '', 'timeout_seconds': '0', 'timeout_action': 'deny'}
        self.client.post(reverse('console:rule_add'), ask)
        self.assertEqual(post, [])
        self.client.post(reverse('console:rule_add'), {**ask, 'priority': '1'})
        self.assertEqual(len(post), 1)

    def test_a_run_tasks_model_records_are_kept(self):
        self.active_run()
        seen = self.stub('DELETE /api/llm/records', {'ok': True})
        self.client.post(self.url('llm_delete', '42'))
        self.assertEqual(seen, [])

    def test_intent_must_be_an_artex_id(self):
        self.stub('GET /api/tasks/77', TASK)
        r = self.client.get(self.url('task_sessions', '77') + '?intent=²')
        self.assertNotContains(r, 'intent #²')


class FourthReviewTests(ConsoleTestCase):
    def test_an_allow_rule_turned_ask_above_a_deny_is_a_guardrail_change(self):
        allow = {**DENY, 'id': 2, 'name': 'ok rm', 'action': 'allow', 'priority': -10}
        self.stub('GET /api/intercept/rules', {'rules': [DENY, allow]})
        put = self.stub('PUT /api/intercept/rules/2', {'id': 2})
        body = {**{k: str(v) for k, v in allow.items() if k != 'id'}, 'enabled': 'on', 'timeout_enabled': '',
                'action': 'ask', 'priority': '10'}
        self.client.post(reverse('console:rule_edit', args=['2']), body)
        self.assertEqual(put, [])
        self.client.post(reverse('console:rule_edit', args=['2']), {**body, 'priority': '-10'})
        self.assertEqual(len(put), 1)

    def test_changing_an_enabled_judge_is_a_guardrail_change(self):
        from ..services.intercept import judge_loosens
        on = {'enabled': True, 'mode': 'closed', 'prompt': 'deny writes', 'fail_action': 'deny'}
        for new in ({**on, 'enabled': False}, {**on, 'mode': 'freeform'}, {**on, 'prompt': 'x'}):
            self.assertTrue(judge_loosens(new, on), new)
        self.assertFalse(judge_loosens(dict(on), on))
        self.assertFalse(judge_loosens({'enabled': False, 'prompt': 'x'}, {'enabled': False}))

    def test_wildcards_check_the_domain_and_bad_names_say_why(self):
        self.active_run()
        open_engagement('acme', scope=[{'kind': 'domain', 'value': 'example.test'}],
                        exclusions=[{'kind': 'host', 'value': 'admin.example.test'}])
        seen = self.stub('POST /api/tasks/42/scope', {'id': 1})
        self.client.post(self.url('scope_add', '42'), {'kind': 'subdomain', 'value': '*.example.test'})
        r = self.client.post(self.url('scope_add', '42'), {'kind': 'subdomain', 'value': 'a-.example.test'},
                             follow=True)
        self.assertEqual(seen, [])
        self.assertContains(r, 'not a plain host name')


class SweepTests(ConsoleTestCase):
    def test_company_domains_are_checked_as_artex_parses_them(self):
        seen = self.stub('POST /api/companies/3/scope', {'added': 1})
        for value in ('evil.com/x.example.test', 'evil.com#.example.test', 'evil.com:x.example.test'):
            self.client.post(self.url('company_scope', '3'), {'scope': f'domain {value}'})
        self.assertEqual(seen, [])

    def test_a_task_outside_its_window_is_not_set_working(self):
        self.active_run()
        engagement = open_engagement('acme')
        engagement.ends_at = engagement.starts_at
        engagement.save()
        sent = [self.stub(f'POST /api/tasks/42/{r}', {'ok': True})
                for r in ('control', 'goals', 'intents/7/control', 'intents/rerun-blocked')]
        self.client.post(self.url('task_do', '42', 'resume'))
        self.client.post(self.url('task_do', '42', 'rerun-blocked'))
        self.client.post(self.url('task_do', '42', 'intent-resume'), {'id': '7'})
        self.client.post(self.url('task_do', '42', 'pause'))
        self.assertEqual([len(s) for s in sent], [1, 0, 0, 0])  # only the pause
        self.assertEqual(sent[0], [{'action': 'pause'}])

    def test_a_hard_cancel_on_a_run_task_is_refused(self):
        self.active_run()
        seen = self.stub('POST /api/tasks/42/intents/7/control', {'ok': True})
        self.client.post(self.url('intent_cancel', '42', '7'), {'reason': 'x', 'hard': 'on'})
        self.assertEqual(seen, [])
        self.client.post(self.url('intent_cancel', '42', '7'), {'reason': 'x'})
        self.assertEqual(seen[0]['mode'], 'soft')

    def test_workspace_keeps_run_evidence(self):
        self.active_run()
        self.stub('GET /api/workspace/list', lambda req: {'path': req.params().get('path', ''), 'entries': []})
        deleted = self.stub('DELETE /api/workspace/delete', {'ok': True})
        written = self.stub('POST /api/workspace/write', {'ok': True})
        for path in ('tasks/42', 'Tasks/42/', 'evidence', './evidence/x', 'tasks', 'tasks/77'):
            self.client.post(self.url('workspace_delete'), {'path': path})
        self.client.post(self.url('workspace_edit'), {'path': 'evidence/a', 'content': 'x'})
        self.client.post(self.url('workspace_edit'), {'path': 'tasks/42/a', 'content': 'x'})
        self.assertEqual([d['path'] for d in deleted], ['tasks/77'])
        self.assertEqual(written, [])

    def test_deleting_a_task_rule_needs_the_guardrail_flow(self):
        seen = self.stub('DELETE /api/tasks/77/intercept-rules/5', {'ok': True})
        r = self.client.post(self.url('task_do', '77', 'rule-delete'), {'id': '5'})
        self.assertRedirects(r, self.url('task_rule_delete', '77', '5'), fetch_redirect_response=False)
        self.client.post(self.url('task_rule_delete', '77', '5'))
        self.assertEqual(seen, [])
        self.client.post(self.url('task_rule_delete', '77', '5'), CONFIRM)
        self.assertEqual(len(seen), 1)
        self.assertTrue(self.entries('guardrail.task.rule.delete'))

    def test_changing_who_answers_through_a_bridge_is_a_guardrail_change(self):
        self.stub('GET /api/chat-bridges', [{'kind': 'telegram', 'enabled': True, 'allowed_chats': ['1'],
                                             'allowed_users': [], 'status': 'ok'}])
        seen = self.stub('PUT /api/chat-bridges/telegram', {'ok': True})
        body = json.dumps({'enabled': True, 'allowed_chats': ['1', '-100999'], 'allowed_users': []})
        self.client.post(self.url('system_edit', 'chat-bridges', 'telegram'), {'data': body})
        self.assertEqual(seen, [])
        self.client.post(self.url('system_edit', 'chat-bridges', 'telegram'), {'data': body, **CONFIRM})
        self.assertEqual(len(seen), 1)

    def test_guarded_settings_need_the_guardrail_flow(self):
        self.stub('GET /api/settings', {'web_search_enabled': False, 'theme': 'dark'})
        seen = self.stub('PUT /api/settings', {'ok': True})
        self.client.post(self.url('setting', 'general'), {'data': json.dumps({'web_search_enabled': True})})
        self.assertEqual(seen, [])
        self.client.post(self.url('setting', 'general'), {'data': json.dumps({'web_search_enabled': True}),
                                                          **CONFIRM})
        self.client.post(self.url('setting', 'general'), {'data': json.dumps({'theme': 'light'})})
        self.assertEqual(len(seen), 2)

    def test_a_backslash_url_rule_is_refused(self):
        self.active_run()
        seen = self.stub('POST /api/tasks/42/intercept-rules', {'id': 1})
        self.client.post(self.url('task_rule_add', '42'), {'action': 'allow', 'kind': 'exact_url',
                                                           'pattern': 'https://evil.com\\@app.example.test/',
                                                           'note': ''})
        self.assertEqual(seen, [])


class LinkTests(ConsoleTestCase):
    def test_a_folder_that_links_to_run_evidence_is_kept(self):
        self.active_run()
        real = {'': '', 'link': 'tasks/42', 'notes': 'notes'}

        def listing(req):
            path = req.params().get('path', '')
            return (200, {'path': real[path], 'entries': []}) if path in real else (404, {'error': 'no such path'})
        self.fake.overrides['GET /api/workspace/list'] = listing
        deleted = self.stub('DELETE /api/workspace/delete', {'ok': True})
        written = self.stub('POST /api/workspace/write', {'ok': True})
        self.client.post(self.url('workspace_delete'), {'path': 'link/findings.db'})
        self.client.post(self.url('workspace_edit'), {'path': 'link/new/x.txt', 'content': 'x'})
        self.client.post(self.url('workspace_delete'), {'path': 'link'})  # removes the link alone
        self.client.post(self.url('workspace_edit'), {'path': 'notes/x.txt', 'content': 'x'})
        self.assertEqual([d['path'] for d in deleted], ['link'])
        self.assertEqual([w['path'] for w in written], ['notes/x.txt'])


class TrafficEvidenceTests(ConsoleTestCase):
    def test_a_run_hosts_traffic_is_kept(self):
        self.active_run()
        seen = self.stub('DELETE /api/traffic/hosts', {'deleted': 1})
        for host in ('app.example.test', 'API.example.test.', 'other.test'):
            self.client.post(self.url('traffic_delete_host'), {'host': host})
        self.assertEqual(seen, [{'hosts': ['other.test']}])

    def test_deleting_everything_and_pruning_need_the_guardrail_flow(self):
        everything = self.stub('DELETE /api/traffic/all', {'ok': True})
        pruned = self.stub('POST /api/traffic/retention/run', {'deleted': 3})
        self.client.post(self.url('traffic_delete_all'))
        self.client.post(self.url('system_test', 'retention'))
        self.assertEqual((everything, pruned), ([], []))
        self.assertEqual(self.client.get(self.url('system_test', 'retention')).status_code, 200)
        self.client.post(self.url('traffic_delete_all'), CONFIRM)
        self.client.post(self.url('system_test', 'retention'), CONFIRM)
        self.assertEqual((len(everything), len(pruned)), (1, 1))
        self.assertTrue(self.entries('guardrail.traffic.delete_all'))
        self.assertEqual(self.client.get(self.url('system_test', 'python')).status_code, 405)


class WorkspaceRoundFiveTests(ConsoleTestCase):
    def setUp(self):
        super().setUp()
        self.active_run()
        self.stub('GET /api/workspace/list', lambda req: {'path': req.params().get('path', ''), 'entries': []})
        self.deleted = self.stub('DELETE /api/workspace/delete', {'ok': True})
        self.written = self.stub('POST /api/workspace/write', {'ok': True})

    def test_a_file_that_links_to_evidence_is_not_written(self):
        self.stub('GET /api/workspace/read', lambda req: {'path': {'note.txt': 'evidence/proof.txt'}.get(
            req.params()['path'], req.params()['path']), 'content': ''})
        self.client.post(self.url('workspace_edit'), {'path': 'note.txt', 'content': 'x'})
        self.client.post(self.url('workspace_edit'), {'path': 'mine.txt', 'content': 'x'})
        self.assertEqual([w['path'] for w in self.written], ['mine.txt'])

    def test_unicode_case_folding_and_spills_are_covered(self):
        for path in ('taſks/42', 'TAſKS/42/x', 'spill', 'spill/tasks', 'spill/tasks/42', 'Spill/Tasks/42/out'):
            self.client.post(self.url('workspace_delete'), {'path': path})
        self.client.post(self.url('workspace_delete'), {'path': 'spill/tasks/77'})
        self.assertEqual([d['path'] for d in self.deleted], ['spill/tasks/77'])

    def test_names_that_fold_to_another_are_refused_everywhere(self):
        read = self.stub('GET /api/workspace/read', {'path': 'x', 'content': ''})
        self.client.get(self.url('workspace_edit'), {'path': 'tranſcripts/s.jsonl'})
        self.client.post(self.url('workspace_delete'), {'path': 'ﬁles/a'})
        self.assertEqual((read, self.deleted), ([], []))
