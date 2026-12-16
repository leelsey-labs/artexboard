# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.contrib.auth.models import Permission, User
from django.urls import reverse

from runs.models import Finding

from .base import FakeArtexTestCase


class FindingActionTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))
        self.run = self.active_run()
        self.f = Finding.objects.create(run=self.run, finding_id='31', fingerprint='fp',
                                        data={'name': 'SQLi', 'severity': 'high', 'status': 'pending'})

    def stub(self, route, body, status=200):
        seen = []
        self.fake.overrides[route] = lambda r: (seen.append(r.json()), (status, body))[1]
        return seen

    def actions(self):
        return [(e['action'], e['phase']) for e in map(json.loads, self.audit_text().splitlines())]

    def test_retest_is_sent_and_audited(self):
        seen = self.stub('POST /api/exploration/findings/31/retests',
                         {'retest': {'id': 4, 'status': 'queued'}, 'created': True}, 202)
        r = self.client.post(reverse('runs:finding_retest', args=[self.f.pk]), {'notes': 'patched in 2.1'})
        self.assertRedirects(r, reverse('runs:finding', args=[self.f.pk]))
        self.assertEqual(seen, [{'notes': 'patched in 2.1'}])
        self.assertIn(('finding.retest', 'ok'), self.actions())

    def test_deepen_needs_a_description_and_an_open_engagement(self):
        seen = self.stub('POST /api/exploration/findings/31/deepen', {'task_id': 42, 'intent_id': '9', 'state': 'open'})
        self.client.post(reverse('runs:finding_deepen', args=[self.f.pk]), {'description': ''})
        self.assertEqual(seen, [])
        from engagements.models import Engagement
        Engagement.objects.filter(slug='acme').update(closed=True)
        self.client.post(reverse('runs:finding_deepen', args=[self.f.pk]), {'description': 'try the admin API'})
        self.assertEqual(seen, [])
        Engagement.objects.filter(slug='acme').update(closed=False)
        self.client.post(reverse('runs:finding_deepen', args=[self.f.pk]), {'description': 'try the admin API'})
        self.assertEqual(seen, [{'description': 'try the admin API'}])

    def test_change_sends_only_set_fields(self):
        seen = self.stub('PATCH /api/exploration/findings/31', {'id': '31'})
        self.client.post(reverse('runs:finding_change', args=[self.f.pk]),
                         {'status': 'risk_accepted', 'severity': '', 'report_state': '', 'name': '', 'vulnclass': ''})
        self.assertEqual(seen, [{'status': 'risk_accepted'}])

    def test_bulk_status(self):
        seen = self.stub('POST /api/exploration/findings/bulk-status', {'results': []})
        self.client.post(reverse('runs:finding_bulk'), {'status': 'fixed', 'pk': [self.f.pk]})
        self.assertEqual(seen, [{'ids': [31], 'status': 'fixed'}])
        self.assertIn(('finding.bulk_status', 'ok'), self.actions())

    def test_lineage_is_read_live_and_shown_inert(self):
        self.stub('GET /api/exploration/findings/31/lineage',
                  {'nodes': [{'id': '5', 'type': 'intent', 'payload': '<script>x</script>'}], 'edges': []})
        r = self.client.get(reverse('runs:finding_lineage', args=[self.f.pk]))
        self.assertContains(r, '&lt;script&gt;')

    def test_needs_permission(self):
        u = User.objects.create_user('viewer', password='x' * 16, is_staff=True)
        u.user_permissions.add(Permission.objects.get(codename='view_finding'))
        self.client.force_login(u)
        self.assertEqual(self.client.get(reverse('runs:finding_retest', args=[self.f.pk])).status_code, 403)
        self.assertNotContains(self.client.get(reverse('runs:finding', args=[self.f.pk])), 'Dig deeper')
