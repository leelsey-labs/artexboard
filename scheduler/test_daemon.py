# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import datetime as dt
import io
from unittest import mock

from django.db import OperationalError
from django.utils import timezone

from artex.fake import pending_dict
from runs.models import Run
from runs.overview import queue, waiting
from runs.services import ServiceError, sync
from runs.tests.base import ACTOR, FakeArtexTestCase

from . import metrics
from .daemon import Daemon
from .models import Schedule

UTC = dt.UTC
NOW = dt.datetime(2026, 12, 16, 12, 30, tzinfo=UTC)
FRESH = {'gate_ok': False, 'last_tick': 0, 'sync_errors': 0, 'gate_error': '', 'gate_since': 0}


def kinds(items):
    return [i['kind'] for i in items]


class DaemonTestCase(FakeArtexTestCase):
    """The daemon's in-process state starts fresh and is put back, as other tests read it."""

    def setUp(self):
        super().setUp()
        state = mock.patch.dict(metrics._state, FRESH)
        state.start()
        self.addCleanup(state.stop)
        self.out = io.StringIO()


class WaitingTests(DaemonTestCase):
    """What the daemon cannot fix by itself reaches Waiting on you, and so the email."""

    def daemon(self, now=NOW, **kw):
        return Daemon(actor=ACTOR, tick=1, sync_every=kw.pop('sync_every', 1), grace=900, out=self.out,
                      now=lambda: now, **kw)

    def schedule(self, **kw):
        return Schedule.objects.create(slug='hourly', profile=self.profile, cron='0 * * * *', timezone='UTC',
                                       base_url='https://app.example.test', root_domain='example.test',
                                       engagement='acme-2026', **kw)

    def test_a_late_slot_is_listed_until_the_next_slot_runs(self):
        s = self.schedule(last_slot=NOW - dt.timedelta(hours=2))
        self.daemon().once()
        s.refresh_from_db()
        self.assertEqual((s.last_skip, s.skipped), ('late', 1))
        item = next(i for i in waiting(NOW) if i['kind'] == 'Slot skipped')
        self.assertEqual(item['tone'], 'red')
        self.assertIn('2026-12-16 12:00 UTC', item['text'])
        self.daemon(NOW + dt.timedelta(minutes=35)).once()  # the 13:00 slot, five minutes late
        s.refresh_from_db()
        self.assertEqual(s.last_skip, '')
        self.assertNotIn('Slot skipped', kinds(waiting(NOW)))

    def test_a_slot_that_could_not_start_is_listed(self):
        s = self.schedule(last_slot=NOW - dt.timedelta(minutes=40), last_run='before')
        with mock.patch('scheduler.daemon.start_run', side_effect=ServiceError('no LLM profile named fast')):
            self.daemon(NOW - dt.timedelta(minutes=25)).once()
        s.refresh_from_db()
        self.assertEqual((s.last_skip, s.last_run), ('failed', 'before'))
        item = next(i for i in waiting(NOW) if i['kind'] == 'Slot skipped')
        self.assertEqual(item['tone'], 'red')
        self.assertIn('could not start its run', item['text'])

    def test_an_overlapping_slot_is_listed_as_amber(self):
        s = self.schedule(last_slot=NOW - dt.timedelta(minutes=40))
        Run.objects.create(key='0' * 16, profile=self.profile, base_url='https://app.example.test',
                           engagement='acme-2026', request={}, started_by=ACTOR, state=Run.State.ACTIVE,
                           task_id='77', schedule=s)
        self.daemon(NOW - dt.timedelta(minutes=25)).once()
        s.refresh_from_db()
        self.assertEqual(s.last_skip, 'overlap')
        item = next(i for i in waiting(NOW) if i['kind'] == 'Slot skipped')
        self.assertEqual(item['tone'], '')

    def test_a_finished_run_left_uncollected_does_not_block_the_next_slot(self):
        s = self.schedule(last_slot=NOW - dt.timedelta(minutes=40))
        Run.objects.create(key='0' * 16, profile=self.profile, base_url='https://app.example.test',
                           engagement='acme-2026', request={}, started_by=ACTOR, state=Run.State.FINISHED,
                           task_id='77', schedule=s, finished_at=NOW - dt.timedelta(hours=1),
                           last_error='finding 3: HTTP 500')
        self.daemon(NOW - dt.timedelta(minutes=25)).once()
        s.refresh_from_db()
        self.assertEqual(s.last_skip, '')
        item = next(i for i in waiting(NOW) if i['kind'] == 'Collection unfinished')
        self.assertIn('finding 3: HTTP 500', item['text'])

    def test_a_refused_scheduled_run_is_listed_while_it_is_the_newest(self):
        s = self.schedule()
        common = dict(profile=self.profile, base_url='https://app.example.test', engagement='acme-2026', request={},
                      started_by=ACTOR)
        refused = Run.objects.create(key='1' * 16, state=Run.State.SUBMIT_FAILED, schedule=s,
                                     last_error='HTTP 400: goal too long', **common)
        Run.objects.create(key='2' * 16, state=Run.State.SUBMIT_FAILED, last_error='by hand', **common)
        items = [i for i in waiting(NOW) if i['kind'] == 'Run refused']
        self.assertEqual([i['key'] for i in items], [f'refused:{refused.pk}'])
        self.assertIn('goal too long', items[0]['text'])
        later = Run.objects.create(key='3' * 16, state=Run.State.ACTIVE, schedule=s, task_id='78', **common)
        Run.objects.filter(pk=later.pk).update(created_at=timezone.now() + dt.timedelta(minutes=1))
        self.assertNotIn('Run refused', kinds(waiting(NOW)))

    def test_paused_writes_are_listed_after_five_minutes_with_the_reason(self):
        metrics.record_tick(False, NOW - dt.timedelta(minutes=6), 'ARTEX 9.9.9 is not on the allow-list')
        metrics.record_tick(False, NOW, 'ARTEX 9.9.9 is not on the allow-list')
        item = waiting(NOW)[0]
        self.assertEqual(item['kind'], 'Writes to ARTEX paused')
        self.assertIn('9.9.9 is not on the allow-list', item['text'])
        self.assertEqual(waiting(NOW - dt.timedelta(minutes=2)), [])  # within five minutes of the change
        metrics.record_tick(True, NOW + dt.timedelta(minutes=1))
        self.assertEqual(waiting(NOW + dt.timedelta(minutes=1)), [])

    def test_a_stopped_daemon_is_listed_but_not_emailed(self):
        item = waiting(NOW)[0]
        self.assertEqual((item['kind'], item['email']), ('Daemon not running', False))
        self.assertEqual(queue([], [], NOW), [])  # without daemon state, as for a single run's page

    def test_unreachable_artex_is_recorded_with_its_reason(self):
        self.fake.stop()
        self.daemon().once()
        st = metrics.daemon_state()
        self.assertFalse(st['gate_ok'])
        self.assertTrue(st['gate_error'])
        self.assertIn('writes paused', self.out.getvalue())


class DaemonLoopTests(DaemonTestCase):
    def test_a_newly_held_call_is_synced_before_the_interval(self):
        run = self.start()
        sync(run.key)
        run.refresh_from_db()
        self.assertEqual(run.live['pending_approvals'], 1)
        self.fake.set_pending(pending_dict(), pending_dict(id=6))
        Daemon(actor=ACTOR, tick=1, sync_every=3600, grace=60, out=self.out).once()
        run.refresh_from_db()
        self.assertEqual(run.live['pending_approvals'], 2)

    def test_the_loop_outlives_a_database_error(self):
        d = Daemon(actor=ACTOR, tick=1, sync_every=1, grace=60, out=self.out)
        calls = []

        def once():
            calls.append(1)
            if len(calls) == 1:
                raise OperationalError('database is locked')
        d.once = once
        with mock.patch('scheduler.daemon.time.sleep'):
            d.run(stop=lambda: len(calls) >= 2)
        self.assertEqual(len(calls), 2)
        self.assertIn('loop failed, retrying next tick: OperationalError: database is locked', self.out.getvalue())

    def test_one_run_failing_skips_neither_the_others_nor_the_tick(self):
        first, second = self.start(), self.start()
        real = sync

        later, clock = NOW + dt.timedelta(seconds=40), [NOW]

        def flaky(key, **kw):
            clock[0] = later  # a slow tick
            if key == first.key:
                raise OperationalError('database is locked')
            return real(key, **kw)
        d = Daemon(actor=ACTOR, tick=1, sync_every=1, grace=60, out=self.out, now=lambda: clock[0])
        with mock.patch('scheduler.daemon.sync', side_effect=flaky), \
                mock.patch('scheduler.daemon.Daemon._enforce_limits', side_effect=RuntimeError('boom')):
            d.once()
        second.refresh_from_db()
        self.assertTrue(second.live.get('synced_at'))
        self.assertIn(f'run {first.key}: sync: database is locked', self.out.getvalue())
        self.assertIn('time limits failed, retrying next tick: RuntimeError: boom', self.out.getvalue())
        self.assertEqual(metrics.daemon_state()['last_tick'], later.timestamp())
