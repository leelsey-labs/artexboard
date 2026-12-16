# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import datetime as dt
import io
from unittest import mock

from django.test import SimpleTestCase
from django.utils import timezone

from artex.client import APIError
from runs.models import Run
from runs.overview import queue
from runs.services import ServiceError, extend, pause, resume, sync, writer
from runs.services.limit import GRACE, deadline, describe, enforce, limit_seconds
from scheduler.daemon import Daemon

from .base import ACTOR, KEY, FakeArtexTestCase

CONTROL = '/api/tasks/42/control'


class DescribeTests(SimpleTestCase):
    def test_describe(self):
        for seconds, text in ((5400, '1 h 30 min'), (2700, '45 min'), (30, '30 s'), (0, '0 s'), (3630, '1 h'),
                              (90, '1 min 30 s')):
            self.assertEqual(describe(seconds), text)


class LimitTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.now = timezone.now()

    def limited(self, seconds=600, ran=dt.timedelta(minutes=20), key=KEY, **fields):
        r = self.active_run(key)
        Run.objects.filter(pk=r.pk).update(request={'name': 'board:test', 'timeout_seconds': seconds},
                                           running_since=self.now - ran, **fields)
        r.refresh_from_db()
        return r

    def test_limit_is_the_request_plus_extensions(self):
        r = self.limited(600, extra_seconds=120)
        self.assertEqual(limit_seconds(r), 720)
        self.assertEqual(deadline(r), r.running_since + dt.timedelta(seconds=720))
        for bad in ('600', True, None, -5):
            r.request = {'timeout_seconds': bad}
            self.assertEqual(limit_seconds(r), 120)
        r.running_since = None
        self.assertIsNone(deadline(r))

    def test_clock_starts_when_the_task_first_runs(self):
        r = self.active_run()
        self.fake.set_task(status='queued', queued=True)
        sync(KEY, now=lambda: self.now)
        r.refresh_from_db()
        self.assertIsNone(r.running_since)
        self.fake.set_task(status='running', queued=False)
        sync(KEY, now=lambda: self.now)
        self.fake.set_task(paused=True)
        sync(KEY, now=lambda: self.now + dt.timedelta(minutes=5))
        r.refresh_from_db()
        self.assertEqual(r.running_since, self.now)

    def test_pauses_once_past_the_limit_and_grace(self):
        w = writer(ACTOR)
        r = self.limited(600, ran=dt.timedelta(seconds=600) + GRACE - dt.timedelta(seconds=1))
        self.assertFalse(enforce(w, r, self.now))
        self.assertTrue(enforce(w, r, self.now + dt.timedelta(seconds=1)))
        self.assertEqual(self.posts(CONTROL), 1)
        r.refresh_from_db()
        self.assertEqual(r.limit_paused_at, self.now + dt.timedelta(seconds=1))
        self.assertFalse(enforce(w, r, self.now + dt.timedelta(hours=1)))
        self.assertEqual(self.posts(CONTROL), 1)
        self.assertIn('board time limit', self.audit_text())

    def test_a_pause_that_may_have_happened_is_not_sent_again(self):
        w = writer(ACTOR)
        for status, marked in ((400, False), (504, True)):
            with self.subTest(status=status):
                Run.objects.all().delete()
                self.fake.set_task(status='running', paused=False)
                r = self.limited()
                with mock.patch.object(w.client, 'control', side_effect=APIError('POST', CONTROL, status, 'x')), \
                        self.assertRaises(APIError):
                    enforce(w, r, self.now)
                r.refresh_from_db()
                self.assertEqual(r.limit_paused_at is not None, marked)
                self.assertEqual(enforce(w, r, self.now), not marked)

    def test_already_paused_or_finished_task_is_left_alone(self):
        w = writer(ACTOR)
        r = self.limited()
        self.fake.set_task(paused=True, status='paused')
        self.assertFalse(enforce(w, r, self.now))
        self.assertEqual(self.posts(CONTROL), 0)
        r.refresh_from_db()
        self.assertEqual((r.paused_since, r.limit_paused_at), (self.now, None))
        Run.objects.filter(pk=r.pk).update(paused_since=None)
        r.refresh_from_db()
        self.fake.set_task(status='done', paused=False)
        self.assertFalse(enforce(w, r, self.now))
        self.assertEqual(self.posts(CONTROL), 0)

    def test_extension_moves_the_deadline_and_rearms_the_pause(self):
        r = self.limited(600, limit_paused_at=self.now)
        extend(ACTOR, '42', 900)
        r.refresh_from_db()
        self.assertEqual((r.extra_seconds, r.limit_paused_at), (900, None))
        self.fake.overrides['POST /api/tasks/42/extend'] = lambda req: (409, {'error': 'task is being deleted'})
        with self.assertRaisesMessage(ServiceError, 'cannot be extended (task is being deleted)'):
            extend(ACTOR, '42', 60)
        r.refresh_from_db()
        self.assertEqual(r.extra_seconds, 900)

    def test_board_limit_extends_alone_when_artex_has_none(self):
        r = self.limited(600, limit_paused_at=self.now)
        self.fake.overrides['POST /api/tasks/42/extend'] = lambda req: (
            409, {'error': 'task has no timeout configured (timeout_seconds=0); cannot extend an unbounded task'})
        self.assertTrue(extend(ACTOR, '42', 300)['board_only'])
        r.refresh_from_db()
        self.assertEqual((r.extra_seconds, r.limit_paused_at), (300, None))
        self.assertIn('task.extend.board', self.audit_text())

    def sync_at(self, minutes, refresh=False, **task):
        self.fake.set_task(**task)
        sync(KEY, now=lambda: self.now + dt.timedelta(minutes=minutes), refresh=refresh)
        return Run.objects.get(key=KEY)

    def test_paused_time_is_given_back(self):
        self.active_run()
        Run.objects.filter(key=KEY).update(request={'name': 'board:test', 'timeout_seconds': 3600})
        r = self.sync_at(0, status='running')
        self.assertEqual(deadline(r), self.now + dt.timedelta(hours=1))
        r = self.sync_at(20, status='paused', paused=True)
        self.assertIsNone(deadline(r))
        r = self.sync_at(60, status='running', paused=False)
        self.assertEqual(r.paused_seconds, 2400)
        self.assertEqual(deadline(r), self.now + dt.timedelta(minutes=100))

    def test_another_servers_task_is_not_synced(self):
        self.active_run()
        self.fake.set_task(name='someone else')
        with self.assertRaisesMessage(ServiceError, 'is not the task of run'):
            sync(KEY, now=lambda: self.now)
        self.assertEqual(Run.objects.get(key=KEY).live, {})

    def test_task_paused_before_it_ran_does_not_start_the_clock(self):
        self.active_run()
        r = self.sync_at(0, status='paused', paused=True, queued=False)
        self.assertIsNone(r.running_since)
        r = self.sync_at(30, status='queued', paused=False, queued=True)
        self.assertIsNone(r.running_since)

    def test_revival_restarts_the_clock_only_after_a_timeout(self):
        for ended, restarts in (('timeout', True), ('done', False)):
            with self.subTest(ended=ended):
                Run.objects.all().delete()
                self.active_run()
                self.sync_at(0, status='running')
                Run.objects.filter(key=KEY).update(limit_paused_at=self.now)
                self.sync_at(10, status=ended)
                r = self.sync_at(20, refresh=True, status='running')
                self.assertEqual(r.running_since, self.now + dt.timedelta(minutes=20) if restarts else self.now)
                # The ten minutes it sat ended are not running time, and the new life can be paused again.
                self.assertEqual(r.paused_seconds, 0 if restarts else 600)
                self.assertIsNone(r.limit_paused_at)

    def test_daemon_syncs_a_revived_run(self):
        self.active_run()
        self.sync_at(0, status='running')
        self.sync_at(10, status='done')
        self.assertEqual(Run.objects.get(key=KEY).state, Run.State.INGESTED)
        self.fake.set_task(status='running')
        Daemon(actor=ACTOR, tick=1, sync_every=60, grace=60, out=io.StringIO()).once()
        self.assertEqual(Run.objects.get(key=KEY).state, Run.State.ACTIVE)

    def test_board_pause_and_resume_move_the_clock(self):
        r = self.limited(ran=dt.timedelta(minutes=1))
        pause(ACTOR, '42')
        r.refresh_from_db()
        self.assertIsNotNone(r.paused_since)
        Run.objects.filter(pk=r.pk).update(paused_since=timezone.now() - dt.timedelta(minutes=7))
        resume(ACTOR, '42')
        r.refresh_from_db()
        self.assertIsNone(r.paused_since)
        self.assertGreaterEqual(r.paused_seconds, 420)

    def daemon(self):
        (self.tmp / 'data').mkdir(exist_ok=True)
        out = io.StringIO()
        return Daemon(actor='daemon', tick=1, sync_every=3600, grace=60, out=out, client=self.fake.client(),
                      now=lambda: self.now), out

    def test_daemon_pauses_overdue_runs(self):
        r = self.limited()
        d, out = self.daemon()
        d.once()
        r.refresh_from_db()
        self.assertEqual(r.limit_paused_at, self.now)
        self.assertEqual(self.posts(CONTROL), 1)
        self.assertIn('paused, past the board time limit of 10 min', out.getvalue())

    def test_daemon_says_once_when_writes_are_paused(self):
        self.configure(versions=[])
        r = self.limited()
        d, out = self.daemon()
        d.once()
        d.once()
        r.refresh_from_db()
        self.assertIsNone(r.limit_paused_at)
        self.assertEqual(self.posts(CONTROL), 0)
        self.assertEqual(out.getvalue().count('the board cannot pause it'), 1)

    def test_overview_flags_the_limit(self):
        r = self.limited()
        self.assertEqual(queue([r], [], self.now)[0]['kind'], 'Time limit passed')
        r.limit_paused_at = r.paused_since = self.now
        item = queue([r], [], self.now)[0]
        self.assertEqual(item['kind'], 'Time limit reached')
        self.assertIn('10 min', item['text'])
        r.paused_since = None
        self.assertIn('someone resumed it', queue([r], [], self.now)[0]['text'])
        self.assertEqual(queue([self.limited(ran=dt.timedelta(minutes=1), key='0' * 16)], [], self.now), [])
