# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import io
import smtplib
import tempfile
from pathlib import Path
from unittest import mock

from django.core import mail
from django.core.management import CommandError, call_command
from django.test import TestCase, override_settings

from runs.models import CheckProfile, Question, Run

from . import notify
from .daemon import Daemon


class NotifyTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cm = override_settings(DATA_DIR=Path(tmp.name), NOTIFY_EMAILS=['ops@example.test'],
                               SITE_URL='https://board.example.test')
        cm.enable()
        self.addCleanup(cm.disable)
        profile = CheckProfile.objects.create(slug='web', timeout_seconds=3600, goal_template='Test {{ base_url }}')
        self.run = Run.objects.create(key='run1', profile=profile, base_url='https://app.example.test',
                                      engagement='acme', request={}, started_by='test', state=Run.State.ACTIVE,
                                      task_id='42')

    def held(self, n):
        Run.objects.filter(pk=self.run.pk).update(live={'pending_approvals': n, 'synced_at': '2026-12-16T00:00:00Z'})

    def test_off_without_recipients(self):
        self.held(1)
        with override_settings(NOTIFY_EMAILS=[]):
            self.assertEqual(notify.notify(), 0)
        self.assertEqual(mail.outbox, [])

    def test_each_item_is_sent_once(self):
        self.held(1)
        Question.objects.create(run=self.run, seq=1, intent_id='7', text='OPERATOR INPUT REQUESTED: secret reply')
        self.assertEqual(notify.notify(), 2)
        self.assertEqual(notify.notify(), 0)
        self.assertEqual(len(mail.outbox), 1)
        m = mail.outbox[0]
        self.assertEqual(m.to, ['ops@example.test'])
        self.assertEqual(m.subject, 'artexboard: 2 new items wait on you')
        self.assertIn('Approval: 1 tool call held', m.body)
        self.assertIn('Run run1 for acme', m.body)
        self.assertIn(f'https://board.example.test/runs/{self.run.pk}/#held', m.body)
        self.assertNotIn('secret reply', m.body)  # written from target output, so it stays on the board

    def test_more_held_calls_and_returning_items_are_sent_again(self):
        self.held(1)
        notify.notify()
        self.held(2)
        self.assertEqual(notify.notify(), 1)
        self.held(1)
        self.assertEqual(notify.notify(), 0)
        self.held(0)
        notify.notify()
        self.held(1)
        self.assertEqual(notify.notify(), 1)
        self.assertEqual(len(mail.outbox), 3)

    def test_a_failed_send_is_retried(self):
        self.held(1)
        with mock.patch.object(notify, 'send_mail', side_effect=smtplib.SMTPException('down')):
            with self.assertRaises(smtplib.SMTPException):
                notify.notify()
        self.assertEqual(notify.notify(), 1)

    def test_stopped_daemon_email(self):
        call_command('notify_stopped', stdout=io.StringIO())
        self.assertEqual(mail.outbox[0].subject, 'artexboard: the daemon has stopped')
        self.assertIn('https://board.example.test/', mail.outbox[0].body)
        with override_settings(NOTIFY_EMAILS=[]), self.assertRaises(CommandError):
            call_command('notify_stopped')

    def test_daemon_logs_a_failure_once(self):
        out = io.StringIO()
        d = Daemon(actor='test', tick=1, sync_every=1, grace=60, out=out)
        with mock.patch.object(notify, 'notify', side_effect=smtplib.SMTPException('down')):
            d._notify(None)
            d._notify(None)
        with mock.patch.object(notify, 'notify', return_value=1):
            d._notify(None)
        log = out.getvalue()
        self.assertEqual(log.count('sending failed'), 1)
        self.assertIn('sending works again', log)
        self.assertIn('emailed 1 new item(s)', log)
