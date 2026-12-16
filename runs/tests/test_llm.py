# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.contrib.auth.models import User
from django.urls import reverse

from reports.render import default_template, render
from reports.snapshot import build
from runs.models import Run
from runs.profiles import validate_profile
from runs.services import InvalidInput, sync

from .base import FakeArtexTestCase

USAGE = {'model': 'claude-opus-5-5', 'calls': 7, 'input_tokens': 12000, 'output_tokens': 900, 'cache_read_tokens': 0,
         'cache_write_tokens': 0}


class PinnedLLMTests(FakeArtexTestCase):
    def pin(self, *names):
        self.profile.llm_profiles = list(names)
        self.profile.save()

    def test_names_resolve_to_ids_in_order(self):
        spare = self.fake.llm.add_profile(name='gpt-spare', format='openai', model='gpt-5')
        main = self.fake.llm.add_profile(name='claude-main', model='claude-opus-5-5', is_default=True)
        self.pin('claude-main', 'gpt-spare')
        run = self.start()
        self.assertEqual(run.request['llm_profile_ids'], [int(main), int(spare)])
        self.assertEqual(self.fake.task['llm_profile_ids'], [int(main), int(spare)])

    def test_an_unknown_name_stops_the_run_before_it_starts(self):
        self.pin('gone')
        with self.assertRaisesMessage(InvalidInput, "no LLM profile named 'gone'"):
            self.start()
        self.assertFalse(Run.objects.exists())
        self.assertEqual(self.posts('/api/tasks'), 0)

    def test_without_pins_nothing_is_sent(self):
        self.assertNotIn('llm_profile_ids', self.start().request)
        self.assertFalse(any(r.path == '/api/llm/profiles' for r in self.fake.requests()))

    def test_profile_validation(self):
        for bad in ('claude', ['a', 'a'], [''], ['a\nb'], [1], [str(i) for i in range(9)]):
            with self.subTest(bad=bad):
                self.profile.llm_profiles = bad
                with self.assertRaisesMessage(ValueError, 'LLM profiles'):
                    validate_profile(self.profile)


class UsageTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.main = self.fake.llm.add_profile(name='claude-main', model='claude-opus-5-5', is_default=True)
        self.profile.llm_profiles = ['claude-main']
        self.profile.save()

    def test_sync_records_the_llm_in_use_and_token_use(self):
        run = self.start()
        self.fake.set_task(active_llm_profile_id=int(self.main), llm_failover_state='chain_exhausted',
                           llm_failover_reason='every pinned profile failed')
        self.fake.llm.set_usage(USAGE)
        sync(run.key)
        run.refresh_from_db()
        self.assertEqual(run.live['llm_usage'], [USAGE])
        self.assertEqual((run.live['llm_active'], run.live['llm_usage_error']), (self.main, ''))
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))
        html = self.client.get(reverse('admin:runs_run_change', args=[run.pk])).content.decode()
        self.assertIn('claude-opus-5-5', html)
        self.assertIn('chain_exhausted', html)
        self.assertIn('Pinned: claude-main', html)
        snap = build(run)
        self.assertEqual(snap['run']['models'], ['claude-opus-5-5'])
        self.assertIn('**Models:** `claude-opus-5-5`', render(snap, default_template())['report.md'].decode())

    def test_unreadable_usage_does_not_fail_the_sync(self):
        run = self.start()
        self.fake.overrides['GET /api/llm/records/by-model'] = lambda r: (404, {'error': 'not found'})
        sync(run.key)
        run.refresh_from_db()
        self.assertIn('404', run.live['llm_usage_error'])
        self.assertEqual(run.live['llm_usage'], [])
        self.assertNotIn('models', build(run)['run'])

    def test_usage_rows_are_cleaned(self):
        run = self.start()
        self.fake.llm.set_usage({'model': 'm' * 300, 'calls': -1, 'input_tokens': True}, 'junk')
        sync(run.key)
        run.refresh_from_db()
        row = run.live['llm_usage'][0]
        self.assertEqual((row['model'], row['calls'], row['input_tokens']), ('m' * 120 + '…', 0, 0))
        self.assertEqual(len(run.live['llm_usage']), 1)
        json.dumps(run.live)
