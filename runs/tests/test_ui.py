# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import datetime as dt

from django.contrib.auth.models import Permission, User
from django.test import SimpleTestCase
from django.urls import reverse
from django.utils import timezone

from artex.fake import finding_dict, pending_dict
from core import ui
from runs.models import Finding, Run
from runs.services import sync
from scheduler.models import Schedule

from .base import FakeArtexTestCase


class HelperTests(SimpleTestCase):
    def test_badge_escapes_and_names_its_meaning(self):
        html = ui.badge('<b>x</b>', 'red')
        self.assertIn('&lt;b&gt;', html)
        self.assertIn('tone-red', html)
        self.assertIn('refused by ARTEX', ui.run_state('submit_failed'))

    def test_severity_unknown_is_info(self):
        self.assertIn('sev-info', ui.severity('"><x'))
        self.assertNotIn('"><x', ui.severity('"><x'))

    def test_times(self):
        now = timezone.now()
        self.assertIn('–', ui.ago('not a time'))
        self.assertIn('–', ui.ago('0001-01-01T00:00:00Z'))
        self.assertIn('ago', ui.ago((now - dt.timedelta(hours=3)).isoformat(), now))
        self.assertIn('in ', ui.ago(now + dt.timedelta(hours=3), now))
        self.assertIn('just now', ui.ago(now, now))


class PageTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))

    def viewer(self):
        u = User.objects.create_user('viewer', password='x' * 16, is_staff=True)
        u.user_permissions.add(*Permission.objects.filter(codename__in=('view_run', 'view_finding')))
        self.client.force_login(u)

    def test_run_page_offers_actions_and_escapes(self):
        run = self.start()
        Run.objects.filter(pk=run.pk).update(
            goals=[{'id': '1', 'text': '<img src=x onerror=alert(1)>', 'state': 'open'}],
            last_error='<script>x</script>', live={'status': 'running', 'guards_ok': True})
        page = self.client.get(reverse('admin:runs_run_change', args=[run.pk])).content.decode()
        for action in ('sync', 'pause'):
            self.assertIn(reverse('admin:runs_run_action', args=[run.pk, action]), page)
        self.assertIn(reverse('admin:runs_run_stop', args=[run.pk]), page)
        self.assertIn('&lt;img src=x', page)
        self.assertIn('&lt;script&gt;x', page)
        self.assertNotIn('<script>x', page)
        self.assertNotIn('id="run_form"', page)  # no outer form around the action forms

    def test_run_actions(self):
        run = self.start()
        url = reverse('admin:runs_run_action', args=[run.pk, 'pause'])
        self.assertEqual(self.client.get(url).status_code, 405)
        self.assertEqual(self.client.post(url).status_code, 302)
        self.assertTrue(self.fake.task['paused'])
        self.assertIn('task.pause', self.audit_text())
        self.assertTrue(Run.objects.get(pk=run.pk).live['paused'])  # refreshed, so the page offers Resume
        self.client.post(reverse('admin:runs_run_action', args=[run.pk, 'resume']))
        self.assertFalse(self.fake.task['paused'])
        self.assertEqual(self.client.post(reverse('admin:runs_run_action', args=[run.pk, 'delete'])).status_code,
                         404)

    def test_viewer_cannot_pause(self):
        run = self.start()
        self.viewer()
        page = self.client.get(reverse('admin:runs_run_change', args=[run.pk])).content.decode()
        self.assertNotIn(reverse('admin:runs_run_action', args=[run.pk, 'pause']), page)
        self.assertEqual(self.client.post(reverse('admin:runs_run_action', args=[run.pk, 'pause'])).status_code,
                         403)
        self.assertFalse(self.fake.task['paused'])

    def test_finding_page_escapes_target_text(self):
        run = self.start()
        self.fake.set_findings(finding_dict(
            id=9, finding_id='9', name='SQLi <b>', severity='high', summary='<script>s</script>',
            traffic_bindings=[{'role': 'proof', 'snapshot': {'method': 'GET', 'url': 'https://app.example.test/?q=<x>',
                                                             'status': 200}}]))
        sync(run.key)
        f = Finding.objects.get(run=run)
        page = self.client.get(reverse('admin:runs_finding_change', args=[f.pk])).content.decode()
        self.assertIn('SQLi &lt;b&gt;', page)
        self.assertIn('&lt;script&gt;s', page)
        self.assertIn('?q=&lt;x&gt;', page)
        self.assertNotIn('<script>s', page)
        self.assertIn(reverse('admin:runs_finding_triage', args=[f.pk]), page)

    def test_approvals_link_their_run(self):
        run = self.start()
        self.fake.set_pending(pending_dict(task_id=run.task_id))
        page = self.client.get(reverse('admin:runs_run_approvals'))
        self.assertContains(page, reverse('admin:runs_run_change', args=[run.pk]))
        self.assertContains(page, 'medium risk')

    def test_lists_render_badges(self):
        run = self.start()
        self.fake.set_findings(finding_dict(id=9, finding_id='9', name='SQLi', severity='critical'))
        sync(run.key)
        Schedule.objects.create(slug='weekly', profile=self.profile, cron='0 2 * * 1', timezone='Europe/London',
                                base_url='https://app.example.test', engagement='acme-2026')
        for name, text in (('runs_run_changelist', 'ab-badge'), ('runs_finding_changelist', 'sev-critical'),
                           ('runs_question_changelist', '<h1>Questions</h1>'),
                           ('reports_report_changelist', '<h1>Reports</h1>'),
                           ('scheduler_schedule_changelist', 'Next run')):
            self.assertContains(self.client.get(reverse(f'admin:{name}')), text, msg_prefix=name)
