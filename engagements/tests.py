# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import datetime as dt
import io
import json

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone

from runs.models import Run
from runs.services import InvalidInput, ServiceError, pause, resume
from runs.tests.base import ACTOR, FakeArtexTestCase, open_engagement
from scheduler.daemon import Daemon

from . import policy
from .models import Engagement


class PolicyTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.e = open_engagement('scoped', scope=[{'kind': 'domain', 'value': 'example.test'},
                                                  {'kind': 'cidr', 'value': '10.0.0.0/16'}],
                                 exclusions=[{'kind': 'host', 'value': 'pay.example.test'},
                                             {'kind': 'ip', 'value': '10.0.9.9'}])

    def check(self, base_url='https://app.example.test', hosts=(), scope=(), rules=(), now=None):
        return policy.check('scoped', base_url, list(hosts), list(scope), list(rules), now)

    def test_hosts_in_scope_pass_and_exclusions_win(self):
        self.check(hosts=['api.example.test', '10.0.1.2'])
        for host in ('pay.example.test', '10.0.9.9', 'example.org', '10.1.0.1', 'example.test.evil'):
            with self.subTest(host=host), self.assertRaises(policy.OutOfBounds):
                self.check(hosts=[host])

    def test_artex_scope_rows_must_stay_inside(self):
        self.check(scope=[{'kind': 'subdomain', 'value': 'api.example.test'}, {'kind': 'cidr', 'value': '10.0.1.0/24'}])
        bad = [{'kind': 'root_domain', 'value': 'example.test'},  # pay.example.test is excluded inside it
               {'kind': 'cidr', 'value': '10.0.0.0/8'}, {'kind': 'cidr', 'value': '10.0.9.0/24'},
               {'kind': 'keyword', 'value': 'acme'}]
        for row in bad:
            with self.subTest(row=row), self.assertRaises(policy.OutOfBounds):
                self.check(scope=[row])

    def test_allow_rules_must_stay_inside_and_block_rules_are_free(self):
        self.check(rules=[{'kind': 'domain_suffix', 'action': 'block', 'pattern': 'anything.org'},
                          {'kind': 'exact_domain', 'action': 'allow', 'pattern': 'api.example.test'}])
        with self.assertRaises(policy.OutOfBounds):
            self.check(rules=[{'kind': 'fuzzy_domain', 'action': 'allow', 'pattern': 'example'}])

    def test_window_closure_and_authorisation(self):
        now = timezone.now()
        with self.assertRaisesRegex(policy.OutOfBounds, 'has ended'):
            self.check(now=now + dt.timedelta(days=400))
        with self.assertRaisesRegex(policy.OutOfBounds, 'not started'):
            self.check(now=now - dt.timedelta(days=2))
        Engagement.objects.filter(slug='scoped').update(authorisation_sha256='')
        with self.assertRaisesRegex(policy.OutOfBounds, 'authorisation'):
            self.check()
        Engagement.objects.filter(slug='scoped').update(closed=True)
        with self.assertRaisesRegex(policy.OutOfBounds, 'closed'):
            self.check()
        with self.assertRaisesRegex(policy.OutOfBounds, 'no engagement'):
            policy.check('missing', 'https://app.example.test', [], [], [])

    def test_invalid_rows_are_refused(self):
        for rows in ([{'kind': 'domain', 'value': 'exa mple'}], [{'kind': 'regex', 'value': '.*'}], {'a': 1}):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                policy.validate_rows(rows, 'scope')


class RunTests(FakeArtexTestCase):
    def test_a_run_outside_the_engagement_never_reaches_artex(self):
        with self.assertRaisesRegex(InvalidInput, 'outside the scope'):
            start_run_for(self, 'https://app.example.org')
        self.assertEqual(self.posts('/api/tasks'), 0)
        self.assertFalse(Run.objects.exists())

    def test_a_closed_engagement_stops_a_pending_submission(self):
        self.fake.overrides['POST /api/tasks'] = lambda r: (503, {'error': 'busy'})
        with self.assertRaises(Exception):
            self.start()
        Engagement.objects.filter(slug='acme-2026').update(closed=True)
        from runs.services import submit
        with self.assertRaisesRegex(ServiceError, 'closed'):
            submit(ACTOR, self.only_run().key)

    def test_resume_is_refused_after_the_window(self):
        run = self.active_run()
        pause(ACTOR, '42')
        Engagement.objects.filter(slug='acme').update(ends_at=timezone.now() - dt.timedelta(minutes=1))
        with self.assertRaisesRegex(ServiceError, 'has ended'):
            resume(ACTOR, '42')
        self.assertTrue(self.fake.task['paused'])
        self.assertEqual(run.engagement, 'acme')

    def test_daemon_pauses_once_when_the_window_ends(self):
        run = self.active_run()
        Engagement.objects.filter(slug='acme').update(ends_at=timezone.now() - dt.timedelta(minutes=1))
        out = io.StringIO()
        d = Daemon(actor=ACTOR, tick=1, sync_every=3600, grace=900, out=out)
        d.once()
        run.refresh_from_db()
        self.assertTrue(self.fake.task['paused'])
        self.assertIsNotNone(run.window_paused_at)
        entries = [json.loads(x) for x in self.audit_text().splitlines()]
        self.assertTrue(any(e['action'] == 'task.pause' and 'window' in e.get('detail', {}).get('reason', '')
                            for e in entries))
        self.fake.set_task(paused=False)
        d.once()
        self.assertFalse(self.fake.task['paused'])  # paused once; a resume is someone's choice, and is listed
        from runs.overview import queue
        self.assertIn('Engagement window over', [i['kind'] for i in queue(Run.objects.all(), [])])


def start_run_for(case, url):
    from runs.services import start_run
    return start_run(ACTOR, case.profile, url, root_domain='example.test', engagement='acme-2026')


class PageTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))

    def test_create_with_authorisation_audits_and_serves_the_file(self):
        doc = SimpleUploadedFile('signed roe.pdf', b'%PDF-1.7 signed')
        r = self.client.post(reverse('engagements:add'), {
            'slug': 'globex-q1', 'name': 'Globex Q1', 'client': 'Globex', 'starts_at': '2026-12-01T09:00',
            'ends_at': '2027-01-31T18:00', 'scope': '[{"kind": "domain", "value": "globex.test"}]',
            'exclusions': '[]', 'authorised_by': 'CISO', 'contact': '', 'notes': '', 'authorisation': doc})
        e = Engagement.objects.get(slug='globex-q1')
        self.assertRedirects(r, reverse('engagements:detail', args=[e.pk]))
        self.assertEqual(len(e.authorisation_sha256), 64)
        self.assertIn('engagement.create', self.audit_text())
        got = self.client.get(reverse('engagements:authorisation', args=[e.pk]))
        self.assertEqual(got.content, b'%PDF-1.7 signed')
        self.assertIn('sandbox', got['Content-Security-Policy'])
        page = self.client.get(reverse('engagements:detail', args=[e.pk])).content.decode()
        self.assertIn('Globex Q1', page)

    def test_bad_scope_is_refused(self):
        r = self.client.post(reverse('engagements:add'), {
            'slug': 'bad', 'name': 'Bad', 'client': 'X', 'scope': '[{"kind": "regex", "value": ".*"}]',
            'exclusions': '[]'})
        self.assertEqual(r.status_code, 200)
        self.assertFalse(Engagement.objects.filter(slug='bad').exists())

    def test_close_is_audited(self):
        e = Engagement.objects.get(slug='acme')
        self.client.post(reverse('engagements:close', args=[e.pk]))
        e.refresh_from_db()
        self.assertTrue(e.closed)
        self.assertIn('engagement.close', self.audit_text())
        self.assertContains(self.client.get(reverse('engagements:list')), 'closed')


class TrendTests(FakeArtexTestCase):
    def test_new_back_kept_and_gone_per_target(self):
        from runs.models import Finding
        from .trend import trend

        def run(key, url, prints, when):
            r = Run.objects.create(key=key, profile=self.profile, base_url=url, engagement='acme', request={},
                                   started_by=ACTOR, state=Run.State.INGESTED)
            Run.objects.filter(pk=r.pk).update(created_at=when)
            for i, fp in enumerate(prints):
                Finding.objects.create(run=r, finding_id=str(i + 1), fingerprint=fp)
            return r
        now = timezone.now()
        run('a' * 16, 'https://app.example.test', ['x', 'y'], now - dt.timedelta(days=3))
        run('b' * 16, 'https://app.example.test', ['y'], now - dt.timedelta(days=2))
        run('c' * 16, 'https://app.example.test', ['x', 'y', 'z'], now - dt.timedelta(days=1))
        run('d' * 16, 'https://api.example.test', ['q'], now)
        t = trend('acme')
        latest_app = next(r for r in t['rows'] if r['run'].key == 'c' * 16)
        self.assertEqual((latest_app['new'], latest_app['back'], latest_app['kept'], latest_app['gone']), (1, 1, 1, 0))
        second = next(r for r in t['rows'] if r['run'].key == 'b' * 16)
        self.assertEqual((second['kept'], second['gone']), (1, 1))
        self.assertEqual((t['open'], t['targets']), (4, 2))
