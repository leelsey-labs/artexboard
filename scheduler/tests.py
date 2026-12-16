# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import datetime as dt
import tempfile
import zoneinfo
from pathlib import Path

from django.contrib.auth.models import Permission, User
from django.core.exceptions import ValidationError
from django.test import TestCase, override_settings

from runs.models import CheckProfile, Run

from . import metrics
from .cron import parse_cron
from .models import Schedule
from .schedule import due, run_key, validate_schedule

UTC = dt.UTC
LONDON = zoneinfo.ZoneInfo('Europe/London')
GOAL = ('Assess the web application at {{ base_url }} for authentication, access control and injection flaws, '
        'staying within the approved scope.')


def make_profile():
    return CheckProfile.objects.create(slug='web-api-baseline', timeout_seconds=3600, goal_template=GOAL)


def make_schedule(profile, **kw):
    fields = dict(slug='weekly-app', profile=profile, cron='0 2 * * 1', timezone='Europe/London',
                  base_url='https://app.example.test', root_domain='example.test', engagement='acme-2026')
    fields.update(kw)
    return Schedule(**fields)


class CronTests(TestCase):
    def test_next(self):
        start = dt.datetime(2026, 12, 15, 10, 30, 45, tzinfo=UTC)  # a Tuesday
        cases = {
            '*/15 * * * *': '2026-12-15T10:45:00+00:00',
            '0 2 * * 1': '2026-12-21T02:00:00+00:00',
            '0 2 * * 7': '2026-12-20T02:00:00+00:00',
            '30 10 * * *': '2026-12-16T10:30:00+00:00',
            '0 0 1 1 *': '2027-01-01T00:00:00+00:00',
            '0 9 1-7 * 1': '2026-12-21T09:00:00+00:00',  # OR semantics: any Monday or days 1-7
            '0 12 29 2 *': '2028-02-29T12:00:00+00:00',
            '5,10 8-9/1 * * *': '2026-12-16T08:05:00+00:00',
            '0 0 */2 * *': '2026-12-17T00:00:00+00:00',  # the step applies to a starred day field
            '0 0 */10 * 1': '2026-12-21T00:00:00+00:00',  # starred day field joins with AND
        }
        for expr, want in cases.items():
            with self.subTest(expr=expr):
                self.assertEqual(parse_cron(expr).next(start).isoformat(), want)

    def test_rejects(self):
        for bad in ('* * * *', '60 * * * *', '* * 0 * *', '5-1 * * * *', '*/0 * * * *', 'a * * * *',
                    '1,,2 * * * *', '-5 * * * *', '1_0 * * * *', '５ * * * *'):
            with self.subTest(expr=bad), self.assertRaises(ValueError):
                parse_cron(bad)

    def test_a_time_the_clocks_skip_fires_when_they_go_forward(self):
        # 01:30 does not exist on 29 March 2026 in London: the clocks go from 01:00 GMT to 02:00 BST.
        c = parse_cron('30 1 * * *')
        got = c.next(dt.datetime(2026, 3, 28, 12, tzinfo=LONDON))
        self.assertEqual(got.astimezone(UTC).isoformat(), '2026-03-29T01:00:00+00:00')
        self.assertEqual(c.next(got).astimezone(UTC).isoformat(), '2026-03-30T00:30:00+00:00')
        every = parse_cron('*/20 * * * *')
        got = every.next(dt.datetime(2026, 3, 29, 0, 50, tzinfo=LONDON))
        self.assertEqual(got.astimezone(UTC).isoformat(), '2026-03-29T01:00:00+00:00')
        self.assertEqual(every.next(got).astimezone(UTC).isoformat(), '2026-03-29T01:20:00+00:00')

    def test_fall_back_fires_once(self):
        c = parse_cron('30 1 * * *')
        first = c.next(dt.datetime(2026, 10, 24, 12, tzinfo=LONDON))
        self.assertEqual(first.astimezone(UTC).isoformat(), '2026-10-25T00:30:00+00:00')
        self.assertEqual(c.next(first).date(), dt.date(2026, 10, 26))

    def test_naive_time_refused(self):
        with self.assertRaises(ValueError):
            parse_cron('* * * * *').next(dt.datetime(2026, 1, 1))


class ScheduleTests(TestCase):
    def setUp(self):
        self.profile = make_profile()

    def test_validate_and_due(self):
        s = make_schedule(self.profile)
        s.full_clean()
        s.save()
        mon = dt.datetime(2026, 12, 21, 2, 30, tzinfo=UTC)
        slot, fire = due(s, None, mon, dt.timedelta(hours=1))
        self.assertTrue(fire)
        self.assertEqual(slot.astimezone(UTC).isoformat(), '2026-12-21T02:00:00+00:00')
        self.assertEqual(due(s, slot, mon, dt.timedelta(hours=1)), (None, False), 'same slot fired twice')
        late = mon + dt.timedelta(hours=3)
        slot2, fire = due(s, slot - dt.timedelta(minutes=1), late, dt.timedelta(hours=1))
        self.assertFalse(fire)
        self.assertIsNotNone(slot2)

    def test_long_gap_restarts_from_grace(self):
        s = make_schedule(self.profile)
        now = dt.datetime(2026, 12, 21, 2, 30, tzinfo=UTC)
        self.assertTrue(due(s, now - dt.timedelta(days=90), now, dt.timedelta(hours=1))[1])

    def test_run_key(self):
        slot = dt.datetime(2026, 12, 21, 2, tzinfo=UTC)
        key = run_key('weekly-app', slot)
        self.assertEqual(key, run_key('weekly-app', slot.astimezone(dt.timezone(dt.timedelta(hours=1)))))
        self.assertEqual(len(key), 16)
        self.assertNotEqual(key, run_key('other', slot))

    def test_rejects(self):
        cases = {
            'bad cron': {'cron': '0 2 * *'},
            'no engagement': {'engagement': ''},
            'bad timezone': {'timezone': 'Mars/Olympus'},
            'path timezone': {'timezone': '../etc/passwd'},
            'bad id': {'slug': 'Weekly App'},
            'no url': {'base_url': ''},
            'bad hosts': {'hosts': [1]},
            'credentials in url': {'base_url': 'https://u:p@app.example.test'},
        }
        for name, kw in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                validate_schedule(make_schedule(self.profile, **kw))
        with self.assertRaises(ValueError):
            validate_schedule(Schedule(slug='x', cron='* * * * *', base_url='https://a.test', engagement='e'))

    def test_broken_profile_fails_on_save(self):
        self.profile.goal_template = 'too short {{ base_url }}'
        with self.assertRaises(ValidationError):
            make_schedule(self.profile).full_clean()

    def test_duplicate_slug(self):
        make_schedule(self.profile).save()
        with self.assertRaises(ValidationError):
            make_schedule(self.profile).full_clean()


class MetricsTests(TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        override = override_settings(DATA_DIR=Path(self.tmp.name))
        override.enable()
        self.addCleanup(override.disable)
        profile = make_profile()
        common = dict(profile=profile, base_url='https://app.example.test', engagement='acme', request={},
                      started_by='test')
        Run.objects.create(key='activerun1', state=Run.State.ACTIVE, **common,
                           live={'pending_approvals': 1, 'open_questions': 2, 'guards_ok': False,
                                 'synced_at': '2026-12-16T00:00:00Z'})
        Run.objects.create(key='doneruns01', state=Run.State.INGESTED, **common,
                           live={'pending_approvals': 5, 'open_questions': 5})

    def get(self, **extra):
        return self.client.get('/metrics', **extra)

    def test_body(self):
        metrics.record_tick(True, dt.datetime(2026, 12, 16, tzinfo=UTC))
        metrics.sync_failed()
        r = self.get()
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r['Content-Type'], metrics.CONTENT_TYPE)
        body = r.content.decode()
        for want in ('artex_board_runs{state="active"} 1', 'artex_board_runs{state="ingested"} 1',
                     'artex_board_version_gate_ok 1', 'artex_board_pending_approvals 1',
                     'artex_board_open_questions 2', 'artex_board_guard_violations 1',
                     'artex_board_last_tick_timestamp_seconds 1797379200', 'artex_board_sync_errors_total 1',
                     '# TYPE artex_board_sync_errors_total counter'):
            self.assertIn(want, body)

    def test_without_daemon_state(self):
        body = self.get().content.decode()
        self.assertIn('artex_board_version_gate_ok 0', body)
        self.assertIn('artex_board_last_tick_timestamp_seconds 0', body)

    def test_access(self):
        self.assertEqual(self.get(REMOTE_ADDR='::1').status_code, 200)
        self.assertEqual(self.get(REMOTE_ADDR='10.0.0.1').status_code, 404)
        self.assertEqual(self.get(HTTP_X_FORWARDED_FOR='203.0.113.9').status_code, 404)
        self.assertEqual(self.client.post('/metrics').status_code, 404)
        user = User.objects.create_user('ops', password='x' * 16, is_staff=True)
        self.client.force_login(user)
        self.assertEqual(self.get(REMOTE_ADDR='10.0.0.1').status_code, 404)
        user.user_permissions.add(Permission.objects.get(codename='view_run', content_type__app_label='runs'))
        self.client.force_login(User.objects.get(pk=user.pk))
        self.assertEqual(self.get(REMOTE_ADDR='10.0.0.1').status_code, 200)
