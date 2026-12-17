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
