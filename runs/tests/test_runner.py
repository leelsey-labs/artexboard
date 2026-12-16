# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from artex.client import APIError, VersionNotAllowed
from audit.log import verify
from runs.models import Run
from runs.services import InvalidInput, ServiceError, UnknownOutcome, pause, start_run, submit

from .base import ACTOR, FakeArtexTestCase


class RunnerTests(FakeArtexTestCase):
    def test_run_records_submits_and_audits(self):
        run = self.start()
        self.assertEqual(self.fake.paths(),
                         ['GET /api/health', 'GET /api/tasks', 'POST /api/tasks', 'POST /api/tasks/42/scope'])
        self.assertEqual((run.state, run.task_id, run.engagement, run.artex_version),
                         (Run.State.ACTIVE, '42', 'acme-2026', '0.7.2'))
        self.assertEqual(run.live['status'], 'running')
        self.assertTrue(run.scope[0]['added'])
        self.assertEqual(self.fake.scope()[0]['value'], 'example.test')
        self.assertEqual(verify(self.audit_path).entries, 4)
        self.assertNotIn(self.fake.password, self.audit_text())

    def test_run_needs_engagement(self):
        with self.assertRaises(InvalidInput):
            start_run(ACTOR, self.profile, 'https://app.example.test', root_domain='example.test')
        with self.assertRaises(InvalidInput):
            start_run(ACTOR, self.profile, 'https://app.example.test', engagement='acme')  # no root domain
        self.assertEqual(self.fake.requests(), [])
        self.assertFalse(Run.objects.exists())

    def test_exactly_once_retry(self):
        run = self.start()
        again = submit(ACTOR, run.key)
        self.assertEqual(again.state, Run.State.ACTIVE)
        submit(ACTOR, run.task_id)  # by task id too
        self.assertEqual(self.posts('/api/tasks'), 1)
        self.assertEqual(self.posts('/api/tasks/42/scope'), 1)
        # A schedule slot reuses its run key: the run is not recorded or created twice.
        start_run(ACTOR, self.profile, 'https://app.example.test', root_domain='example.test',
                  engagement='acme-2026', run_key=run.key)
        self.assertEqual((Run.objects.count(), self.posts('/api/tasks')), (1, 1))

    def test_adopts_task_when_reply_is_lost(self):
        def lost(req):
            self.fake.create_task(req.json())
            return 502, b''
        self.fake.overrides['POST /api/tasks'] = lost
        run = self.start()
        self.assertEqual(self.posts('/api/tasks'), 1)
        self.assertEqual((run.state, run.task_id), (Run.State.ACTIVE, '42'))
        self.assertIn('"action":"task.adopt"', self.audit_text())

    def test_busy_server_is_retried(self):
        self.fake.overrides['POST /api/tasks'] = lambda r: (503, {'error': 'sandbox not ready'})
        with self.assertRaises(UnknownOutcome):
            self.start()
        run = self.only_run()
        self.assertEqual(run.state, Run.State.SUBMITTING)
        del self.fake.overrides['POST /api/tasks']
        self.assertEqual(submit(ACTOR, run.key).state, Run.State.ACTIVE)

    def test_unknown_outcome_then_submit_adopts(self):
        self.fake.overrides['POST /api/tasks'] = lambda r: (504, b'')
        with self.assertRaises(UnknownOutcome) as cm:
            self.start()
        self.assertIn('again to reconcile', str(cm.exception))
        run = self.only_run()
        self.assertEqual(cm.exception.run.key, run.key)
        self.assertEqual(run.state, Run.State.SUBMITTING)
        self.assertIn('outcome unknown', run.last_error)
        self.fake.create_task(run.request)  # ARTEX did create the task after all
        run = submit(ACTOR, run.key)
        self.assertEqual((run.state, run.last_error), (Run.State.ACTIVE, ''))
        self.assertIn('"action":"task.adopt"', self.audit_text())
        self.assertEqual(self.posts('/api/tasks'), 1)

    def test_definite_refusal_marks_submit_failed(self):
        self.fake.overrides['POST /api/tasks'] = lambda r: (400, {'error': 'goal too short'})
        with self.assertRaises(APIError):
            self.start()
        run = self.only_run()
        self.assertEqual(run.state, Run.State.SUBMIT_FAILED)
        self.assertIn('goal too short', run.last_error)
        with self.assertRaisesMessage(ServiceError, 'start a new run'):
            submit(ACTOR, run.key)
        self.assertEqual(self.posts('/api/tasks'), 1)

    def test_scope_partially_added_then_retried(self):
        self.profile.scope = [{'kind': 'root_domain', 'value': '{{ root_domain }}'},
                              {'kind': 'subdomain', 'value': 'api.{{ root_domain }}'}]
        self.profile.save()
        real = self.fake._route

        def flaky(req):
            if req.json().get('value') == 'api.example.test':
                return 503, {'error': 'busy'}
            return real(req)
        self.fake.overrides['POST /api/tasks/42/scope'] = flaky
        with self.assertRaisesMessage(ServiceError, 'egress stays closed for 1 scope row(s)'):
            self.start()
        run = self.only_run()
        self.assertEqual(run.state, Run.State.ACTIVE)
        self.assertEqual([s['added'] for s in run.scope], [True, False])
        self.assertIn('busy', run.scope[1]['error'])
        del self.fake.overrides['POST /api/tasks/42/scope']
        run = submit(ACTOR, run.key)
        self.assertEqual([s['added'] for s in run.scope], [True, True])
        self.assertEqual([s['value'] for s in self.fake.scope()], ['example.test', 'api.example.test'])
        self.assertEqual((self.posts('/api/tasks'), self.posts('/api/tasks/42/scope')), (1, 3))

    def test_ambiguous_task_name_is_refused(self):
        run = self.start()
        run.state, run.task_id = Run.State.SUBMITTING, ''
        run.save()
        task = self.fake.task
        self.fake.overrides['GET /api/tasks'] = lambda r: (200, {'tasks': [task, {**task, 'id': '43'}]})
        with self.assertRaisesMessage(ServiceError, 'resolve this in ARTEX first'):
            submit(ACTOR, run.key)
        self.assertEqual(self.posts('/api/tasks'), 1)


class VersionGateTests(FakeArtexTestCase):
    def test_writes_refused_by_version_gate(self):
        for versions, exc in (([], ServiceError), (['0.6.0'], VersionNotAllowed)):
            self.configure(versions)
            with self.subTest(versions=versions), self.assertRaises(exc):
                pause(ACTOR, '42')
            with self.assertRaises(exc):
                self.start()
            self.assertFalse(self.audit_path.exists(), 'audit log touched before the gate passed')
        self.assertFalse(Run.objects.exists())
        self.assertTrue(all(r.method == 'GET' for r in self.fake.requests()))


class LeaseTests(FakeArtexTestCase):
    def test_concurrent_submit_is_refused_without_contacting_artex(self):
        from runs.services.lease import Busy, leased
        run = self.start()
        run.state, run.task_id = Run.State.SUBMITTING, ''
        run.save()
        before = len(self.fake.requests())
        with leased(run.key):
            with self.assertRaises(Busy):
                submit(ACTOR, run.key)
        self.assertEqual([r.path for r in self.fake.requests()[before:]], ['/api/health'])
        submit(ACTOR, run.key)
        run.refresh_from_db()
        self.assertEqual((run.state, run.lease_owner, run.lease_until), (Run.State.ACTIVE, '', None))

    def test_expired_lease_is_taken_over_and_old_holder_stops(self):
        import datetime as dt

        from django.utils import timezone

        from runs.services.lease import Busy, leased
        run = self.start()
        with leased(run.key) as (_, lease):
            Run.objects.filter(pk=run.pk).update(lease_until=timezone.now() - dt.timedelta(seconds=1))
            with leased(run.key):
                with self.assertRaises(Busy):
                    lease.renew()


class ProfileRenderTests(FakeArtexTestCase):
    def test_field_the_run_does_not_have_is_an_error(self):
        from runs.profiles import render
        with self.assertRaisesMessage(ValueError, "'root_domain', which this run does not have"):
            render(self.profile, 'abcdef0123456789', 'https://app.example.test', engagement='acme')
        with self.assertRaises(InvalidInput):
            start_run(ACTOR, self.profile, 'https://app.example.test', engagement='acme')
        self.assertFalse(Run.objects.exists())
