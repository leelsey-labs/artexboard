# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import datetime as dt

from django.utils import timezone

from engagements.models import Engagement
from runs.models import Finding, Run
from runs.services import InvalidInput, ServiceError, decide, stop
from runs.services.findings import deepen, retest
from scheduler.daemon import Daemon

from .base import ACTOR, FakeArtexTestCase


class EngagementGateTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.run = self.active_run()
        self.f = Finding.objects.create(run=self.run, finding_id='31', fingerprint='fp', data={'name': 'SQLi'})

    def close(self):
        Engagement.objects.filter(slug='acme').update(ends_at=timezone.now() - dt.timedelta(minutes=1))

    def test_stop_with_resume_does_not_revive_a_task_the_window_keeps_paused(self):
        self.close()
        self.fake.set_task(paused=True)
        with self.assertRaises(ServiceError):
            stop(ACTOR, '42', 'scope done', resume=True)
        self.assertFalse([r for r in self.fake.requests() if r.method == 'PATCH'])

    def test_retest_and_deepen_of_a_finished_run_respect_the_engagement(self):
        Run.objects.filter(pk=self.run.pk).update(state=Run.State.INGESTED)
        self.close()
        self.f.refresh_from_db()
        with self.assertRaises(InvalidInput):
            retest(ACTOR, self.f, 'again')
        with self.assertRaises(InvalidInput):
            deepen(ACTOR, self.f, 'look further')
        self.assertFalse([r for r in self.fake.requests() if r.method == 'POST'])

    def test_allow_is_refused_once_the_window_is_over_but_deny_still_works(self):
        self.close()
        with self.assertRaises(ServiceError):
            decide(ACTOR, 5, 'allow')
        decide(ACTOR, 5, 'deny')

    def test_a_reopened_window_is_enforced_again_when_it_ends(self):
        self.close()
        d = Daemon(actor=ACTOR, tick=1, sync_every=3600, grace=900)
        d.once()
        self.assertTrue(self.fake.task['paused'])
        Engagement.objects.filter(slug='acme').update(ends_at=timezone.now() + dt.timedelta(days=1))
        d.once()
        self.run.refresh_from_db()
        self.assertIsNone(self.run.window_paused_at)
        self.fake.set_task(paused=False)
        self.close()
        d.once()
        self.assertTrue(self.fake.task['paused'])
