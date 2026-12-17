# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.urls import reverse

from runs.services import tool_input_sha256

from .base import PASSWORD, ConsoleTestCase

DENY = {'id': 5, 'name': 'no rm', 'enabled': True, 'priority': 0, 'match_target': 'tool_input',
        'match_type': 'string', 'pattern': 'rm -rf', 'action': 'deny', 'message': '', 'timeout_enabled': False,
        'timeout_seconds': 0, 'timeout_action': 'deny'}
RULE = {'name': 'r', 'enabled': 'on', 'priority': '0', 'match_target': 'tool_name', 'match_type': 'string',
        'pattern': 'Read', 'action': 'ask', 'message': '', 'timeout_seconds': '0', 'timeout_action': 'deny'}
CONFIRM = {'reason': 'lab only', 'current_password': PASSWORD}


class RuleTests(ConsoleTestCase):
    def setUp(self):
        super().setUp()
        self.stub('GET /api/intercept/rules', {'rules': [DENY]})

    def test_an_ask_rule_is_saved_directly(self):
        seen = self.stub('POST /api/intercept/rules', {'id': 9})
        self.client.post(reverse('console:rule_add'), RULE)
        self.assertEqual(seen[0]['action'], 'ask')
        self.assertTrue(self.entries('intercept.rule.save'))

    def test_an_allow_rule_asks_for_a_reason_and_the_password(self):
        seen = self.stub('POST /api/intercept/rules', {'id': 9})
        r = self.client.post(reverse('console:rule_add'), {**RULE, 'action': 'allow'})
        self.assertContains(r, 'Current password')
        self.assertEqual(seen, [])
        self.client.post(reverse('console:rule_add'), {**RULE, 'action': 'allow', **CONFIRM})
        self.assertEqual(seen[0]['action'], 'allow')
        self.assertEqual(self.entries('guardrail.intercept.rule.save')[0]['detail']['reason'], 'lab only')

    def test_an_account_with_nothing_to_confirm_with_cannot_loosen(self):
        seen = self.stub('POST /api/intercept/rules', {'id': 9})
        u = self.user('view_console', 'manage_intercept', 'weaken_guardrail')
        u.set_unusable_password()
        u.save()
        self.client.force_login(u)
        r = self.client.post(reverse('console:rule_add'), {**RULE, 'action': 'allow', 'reason': 'x'})
        self.assertContains(r, 'no password or authenticator')
        self.assertEqual(seen, [])

    def test_disabling_a_deny_rule_is_a_guardrail_change(self):
        seen = self.stub('POST /api/intercept/rules/5/toggle', {'ok': True})
        self.client.post(reverse('console:rule_action', args=['5', 'disable']))
        self.assertEqual(seen, [])
        self.client.post(reverse('console:rule_action', args=['5', 'disable']), CONFIRM)
        self.assertEqual(seen, [{'enabled': False}])

    def test_overview_renders(self):
        for route, body in (('GET /api/asset-intercept/rules', {'rules': []}),
                            ('GET /api/intercept/judge', {'enabled': False}),
                            ('GET /api/intercept/tool-config', {'enabled_tools': ['Bash']}),
                            ('GET /api/target-gate/exemptions', {'exemptions': [], 'derived': []}),
                            ('GET /api/target-gate/exemptions/history', {'changes': []}),
                            ('GET /api/target-gate/posture', {'ungated_unfinished_tasks': 1})):
            self.stub(route, body)
        r = self.client.get(reverse('console:intercept'))
        self.assertContains(r, 'no rm')
        self.assertContains(r, 'without the target gate')


class JSONSettingTests(ConsoleTestCase):
    def test_removing_a_tool_from_approval_needs_the_guardrail_flow(self):
        self.stub('GET /api/intercept/tool-config', {'enabled_tools': ['Bash', 'Write']})
        seen = self.stub('PUT /api/intercept/tool-config', {'ok': True})
        self.client.post(reverse('console:tools'), {'data': json.dumps(['Bash', 'Write', 'Edit'])})
        self.assertEqual(seen, [{'enabled_tools': ['Bash', 'Write', 'Edit']}])
        self.client.post(reverse('console:tools'), {'data': json.dumps(['Bash'])})
        self.assertEqual(len(seen), 1)
        self.client.post(reverse('console:tools'), {'data': json.dumps(['Bash']), **CONFIRM})
        self.assertEqual(seen[1], {'enabled_tools': ['Bash']})
        self.assertIn('Write', str(self.entries('guardrail.intercept.tools')[0]['detail']['removed']))

    def test_adding_an_exemption_needs_the_guardrail_flow_and_removing_does_not(self):
        self.stub('GET /api/target-gate/exemptions', {'exemptions': [{'host': 'a.test', 'port': 443}]})
        seen = self.stub('PUT /api/target-gate/exemptions', {'exemptions': []})
        self.client.post(reverse('console:exemptions'), {'data': '[]'})
        self.assertEqual(seen, [{'exemptions': []}])
        new = json.dumps([{'host': 'b.test', 'port': 443}])
        self.client.post(reverse('console:exemptions'), {'data': new})
        self.assertEqual(len(seen), 1)

    def test_a_judge_that_allows_on_failure_needs_the_guardrail_flow(self):
        self.stub('GET /api/intercept/judge', {'enabled': True, 'fail_action': 'deny'})
        seen = self.stub('PUT /api/intercept/judge', {'ok': True})
        self.client.post(reverse('console:judge'), {'data': json.dumps({'enabled': True, 'fail_action': 'allow'})})
        self.assertEqual(seen, [])
        self.client.post(reverse('console:judge'), {'data': json.dumps({'enabled': False})})
        self.assertEqual(seen, [])
        self.client.post(reverse('console:judge'), {'data': json.dumps({'enabled': True, 'fail_action': 'deny'})})
        self.assertEqual(seen, [{'enabled': True, 'fail_action': 'deny'}])


class BulkDecideTests(ConsoleTestCase):
    def test_each_call_is_pinned_to_its_hash(self):
        held = [{'id': 1, 'task_id': '42', 'tool_name': 'Bash', 'tool_input': {'command': 'id'}},
                {'id': 2, 'task_id': '42', 'tool_name': 'Bash', 'tool_input': {'command': 'whoami'}}]
        self.stub('GET /api/intercept/pending', {'pending': held})
        seen = self.stub('POST /api/intercept/pending/1/decide', {'ok': True})
        other = self.stub('POST /api/intercept/pending/2/decide', {'ok': True})
        self.client.post(reverse('runs:approvals_bulk'), {'decision': 'allow', 'pick': [
            f'1:{tool_input_sha256(held[0])}', f'2:{"0" * 64}']})
        self.assertEqual(seen, [{'decision': 'allowed'}])
        self.assertEqual(other, [])
