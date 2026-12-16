# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.contrib.auth.models import Permission, User
from django.test import override_settings
from django.urls import reverse

from reports.publish import publish
from reports.render import available, chosen, default_template
from runs.models import Run, TrafficCapture

from .base import ACTOR, FakeArtexTestCase

HAR = b'{"log": {"entries": [{"request": {"headers": [{"name": "Cookie", "value": "sid=topsecret"}]}}]}}'


class ReportAndHarTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))
        self.run = self.active_run()

    def har_route(self):
        self.fake.overrides['GET /api/traffic/export/har'] = lambda r: (200, HAR, {
            'X-ARTEX-HAR-Exported': '1', 'X-ARTEX-HAR-Matched': '3', 'X-ARTEX-HAR-Truncated': 'true',
            'X-ARTEX-HAR-Truncated-Reason': 'max entries'})

    def test_capture_keeps_the_file_and_reading_it_is_audited(self):
        self.har_route()
        self.client.post(reverse('runs:har_capture', args=[self.run.pk]))
        cap = TrafficCapture.objects.get()
        self.assertEqual((cap.entries, cap.matched, cap.truncated), (1, 3, 'max entries'))
        r = self.client.get(reverse('runs:har_download', args=[self.run.pk, cap.pk]))
        self.assertEqual(b''.join(r.streaming_content), HAR)
        log = self.audit_text()
        self.assertIn('raw.har.capture', log)
        self.assertIn('raw.har.read', log)
        self.assertNotIn('topsecret', log)

    def test_har_needs_view_raw(self):
        self.har_route()
        u = User.objects.create_user('viewer', password='x' * 16, is_staff=True)
        u.user_permissions.add(Permission.objects.get(codename='view_run'))
        self.client.force_login(u)
        self.assertEqual(self.client.post(reverse('runs:har_capture', args=[self.run.pk])).status_code, 403)
        self.assertNotContains(self.client.get(reverse('runs:detail', args=[self.run.pk])), 'Keep traffic as HAR')

    def test_summary_engagement_and_traffic_are_in_the_report(self):
        self.har_route()
        self.client.post(reverse('runs:har_capture', args=[self.run.pk]))
        Run.objects.filter(pk=self.run.pk).update(state=Run.State.INGESTED)
        self.run.refresh_from_db()
        rep, snap = publish(self.run, ACTOR, draft=True, summary='Two <b>serious</b> issues.')
        self.assertEqual(snap['summary'], 'Two <b>serious</b> issues.')
        self.assertEqual(snap['engagement']['name'], 'acme')
        self.assertEqual(len(snap['traffic']), 1)
        from reports.render import render
        html = render(snap, default_template())['report.html'].decode()
        self.assertIn('Two &lt;b&gt;serious&lt;/b&gt; issues.', html)
        self.assertIn(snap['traffic'][0]['sha256'], html)

    def test_templates_are_chosen_from_the_data_folder(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d, override_settings(DATA_DIR=Path(d)):
            t = Path(d) / 'report_templates' / 'client-a'
            t.mkdir(parents=True)
            (t / 'template.json').write_text(json.dumps({'id': 'client-a', 'version': 2}))
            (t / 'report.md').write_text('# {{ run.key }}')
            (t / 'report.html').write_text('<p>{{ run.key }}</p>')
            (Path(d) / 'report_templates' / 'broken').mkdir()
            self.assertEqual([c for c, _ in available()], ['', 'client-a'])
            self.assertEqual(chosen('client-a').name, 'client-a@v2')
            with self.assertRaises(Exception):
                chosen('../client-a')
