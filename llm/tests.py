# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.contrib.auth.models import Permission, User
from django.urls import reverse

from artex import contract
from artex.client import APIError, MAX_ERROR_RUNES
from llm.service import _without
from runs.tests.base import FakeArtexTestCase

KEY = 'sk-ant-test-0123456789abcdef'
FORM = {'name': 'claude-main', 'format': 'anthropic', 'model': 'claude-opus-5-5', 'base_url': '', 'api_key': '',
        'priority': '10', 'streaming': 'on', 'context_window_k': '0', 'max_tokens': '0', 'thinking_type': '',
        'reasoning_effort': ''}


class LLMTestCase(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.llm = self.fake.llm
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))

    def url(self, name, *args):
        return reverse(f'llm:{name}', args=args)

    def entries(self, action):
        return [e for e in map(json.loads, self.audit_text().splitlines()) if e['action'] == action]

    def user(self, *codenames):
        u = User.objects.create_user(f'user{User.objects.count()}', password='x' * 16, is_staff=True)
        u.user_permissions.add(*Permission.objects.filter(content_type__app_label='llm', codename__in=codenames))
        self.client.force_login(u)


class PageTests(LLMTestCase):
    def test_overview_shows_profiles_health_and_failover(self):
        main = self.llm.add_profile(name='claude-main', model='claude-opus-5-5', api_key=KEY, is_default=True)
        spare = self.llm.add_profile(name='gpt-spare', format='openai', model='gpt-5', priority=5)
        self.llm.trip(spare, 'HTTP 529 overloaded')
        self.llm.enabled = True
        html = self.client.get(self.url('list')).content.decode()
        self.assertIn('claude-main', html)
        self.assertIn('…cdef', html)
        self.assertNotIn(KEY, html)
        self.assertIn('HTTP 529 overloaded', html)
        self.assertIn('refuses on safety', html)
        self.assertIn(self.url('action', spare, 'reset'), html)
        self.assertNotIn(self.url('action', main, 'activate'), html)
        self.assertLess(html.index('claude-main'), html.index('gpt-spare'))

    def test_unreachable_artex_is_reported(self):
        self.fake.overrides['GET /api/llm/profiles'] = lambda r: (503, {'error': 'down'})
        r = self.client.get(self.url('list'))
        self.assertContains(r, 'Could not read the LLM settings from ARTEX')

    def test_permissions(self):
        pid = self.llm.add_profile(name='a', model='m')
        self.user()
        self.assertEqual(self.client.get(self.url('list')).status_code, 403)
        self.user('view_profile')
        r = self.client.get(self.url('list'))
        self.assertEqual(r.status_code, 200)
        self.assertNotContains(r, self.url('change', pid))
        for url in (self.url('add'), self.url('change', pid), self.url('delete', pid)):
            self.assertEqual(self.client.get(url).status_code, 403, url)
        for url in (self.url('action', pid, 'test'), self.url('pool')):
            self.assertEqual(self.client.post(url).status_code, 403, url)
        self.assertEqual(self.llm.tests, 0)

    def test_contract_matches_the_fake(self):
        self.llm.add_profile(name='a', model='m', api_key=KEY, proxy='http://proxy.test:3128', is_default=True)
        self.llm.trip(self.llm.add_profile(name='b', model='m'))
        self.llm.set_usage({'model': 'm', 'calls': 2, 'input_tokens': 10, 'output_tokens': 5, 'cache_read_tokens': 0,
                            'cache_write_tokens': 0})
        checks = [c for c in contract.check(self.fake.client(), '42') if c.name.startswith('llm-')]
        self.assertEqual(len(checks), 3)
        self.assertEqual([c.as_dict() for c in checks if not c.ok], [])


class ChangeTests(LLMTestCase):
    def test_add_passes_the_key_through_and_keeps_no_copy(self):
        r = self.client.post(self.url('add'), {**FORM, 'api_key': KEY})
        self.assertRedirects(r, self.url('list'), fetch_redirect_response=False)
        self.assertEqual(self.llm.keys(), {'claude-main': KEY})
        [attempt, ok] = self.entries('llm.profile.save')
        self.assertEqual(attempt['detail']['key'], 'replaced')
        self.assertEqual(ok['phase'], 'ok')
        self.assertNotIn(KEY, self.audit_text())
        body = json.loads(next(q.body for q in self.fake.requests() if q.path == '/api/llm/profiles'
                               and q.method == 'POST'))
        self.assertEqual((body['id'], body['priority'], body['streaming']), (0, 10, True))

    def test_edit_keeps_what_the_form_does_not_show(self):
        pid = self.llm.add_profile(name='claude-main', model='old', api_key=KEY, proxy='http://u:p@proxy.test:3128',
                                   rate_per_minute=30, price_input_per_m=3.0, extra_body='{}', max_tokens_field='')
        r = self.client.get(self.url('change', pid))
        self.assertContains(r, 'value="old"')
        self.assertNotContains(r, 'proxy.test')
        self.client.post(self.url('change', pid), {**FORM, 'model': 'new'})
        p = self.llm.stored(pid)
        self.assertEqual((p['model'], p['rate_per_minute'], p['price_input_per_m']), ('new', 30, 3.0))
        self.assertEqual((p['api_key'], p['proxy']), (KEY, 'http://u:p@proxy.test:3128'))
        self.assertEqual(self.entries('llm.profile.save')[0]['detail']['key'], 'unchanged')

    def test_route_change_needs_the_key_again(self):
        pid = self.llm.add_profile(name='claude-main', model='m', api_key=KEY)
        r = self.client.post(self.url('change', pid), {**FORM, 'base_url': 'https://gateway.example.test/v1'})
        self.assertContains(r, 'enter the API key when changing')
        self.assertEqual(self.llm.stored(pid)['base_url'], '')
        self.client.post(self.url('change', pid), {**FORM, 'base_url': 'https://gateway.example.test/v1',
                                                    'api_key': 'sk-new-key-9999'})
        self.assertEqual(self.llm.stored(pid)['base_url'], 'https://gateway.example.test/v1')

    def test_a_key_cut_by_the_error_limit_is_scrubbed(self):
        pad = 'x' * (MAX_ERROR_RUNES - 6)
        self.fake.overrides['POST /api/llm/profiles'] = lambda r: (400, {'error': f'{pad} {KEY}'})
        with self.assertRaises(APIError) as caught:
            _without(KEY, lambda: self.fake.client().save_llm_profile({}))()
        self.assertEqual(caught.exception.status, 400)
        self.assertTrue(caught.exception.message.endswith(f'{pad} [key]…'))
        self.assertNotIn(KEY[:5], str(caught.exception))

    def test_an_error_quoting_the_key_is_scrubbed(self):
        self.fake.overrides['POST /api/llm/profiles'] = lambda r: (400, {'error': f'bad key {KEY} for gateway'})
        r = self.client.post(self.url('add'), {**FORM, 'api_key': KEY})
        self.assertContains(r, 'bad key [key] for gateway')
        self.assertNotContains(r, KEY)
        self.assertNotIn(KEY, self.audit_text())
        self.assertEqual(self.entries('llm.profile.save')[-1]['phase'], 'error')

    def test_form_refuses_bad_input(self):
        for field, value in (('base_url', 'ftp://x.test'), ('base_url', 'https://u:p@x.test'),
                             ('api_key', 'two words'), ('name', 'a\x07b'), ('format', 'gemini')):
            with self.subTest(field=field):
                r = self.client.post(self.url('add'), {**FORM, field: value})
                self.assertEqual(r.status_code, 200)
        self.assertEqual(self.llm.keys(), {})
        self.assertEqual(self.audit_text(), '')

    def test_delete(self):
        active = self.llm.add_profile(name='a', model='m', is_default=True)
        other = self.llm.add_profile(name='b', model='m')
        self.assertContains(self.client.get(self.url('delete', other)), 'Delete profile')
        self.client.post(self.url('delete', active))
        self.assertIn('a', self.llm.keys())
        self.client.post(self.url('delete', other))
        self.assertEqual(set(self.llm.keys()), {'a'})
        self.assertEqual([e['phase'] for e in self.entries('llm.profile.delete')], ['attempt', 'error', 'attempt',
                                                                                    'ok'])

    def test_activate_test_reset_and_pool(self):
        a = self.llm.add_profile(name='a', model='m', api_key=KEY, is_default=True)
        b = self.llm.add_profile(name='b', model='m')
        self.llm.trip(b)
        self.client.post(self.url('action', b, 'activate'))
        self.assertTrue(self.llm.stored(b)['is_default'])
        r = self.client.post(self.url('action', a, 'test'), follow=True)
        self.assertContains(r, 'answered with m')
        r = self.client.post(self.url('action', b, 'test'), follow=True)
        self.assertContains(r, 'failed: HTTP 401: invalid x-api-key')
        self.client.post(self.url('action', b, 'reset'))
        self.assertEqual(self.client.get(self.url('list')).content.decode().count('Clear failures'), 0)
        self.client.post(self.url('pool'), {'enabled': 'on'})
        self.assertEqual((self.llm.enabled, self.llm.bind_fallback), (True, False))
        self.assertEqual([e['phase'] for e in self.entries('llm.profile.test')], ['attempt', 'ok', 'attempt',
                                                                                  'error'])
        self.assertEqual(self.entries('llm.pool.set')[0]['detail'], {'enabled': 'on', 'bind_fallback': 'off'})
        self.assertEqual(len(self.entries('llm.pool.reset')), 2)
        self.assertEqual(self.client.get(self.url('action', a, 'test')).status_code, 405)
        self.assertEqual(self.client.post(self.url('action', a, 'nope')).status_code, 404)

    def test_version_gate_blocks_changes(self):
        self.configure(versions=['0.0.1'])
        pid = self.llm.add_profile(name='a', model='m')
        self.client.post(self.url('add'), {**FORM, 'api_key': KEY})
        self.client.post(self.url('action', pid, 'activate'))
        self.client.post(self.url('pool'), {'enabled': 'on'})
        writes = [q for q in self.fake.requests() if q.method != 'GET']
        self.assertEqual(writes, [])
        self.assertEqual(self.audit_text(), '')
