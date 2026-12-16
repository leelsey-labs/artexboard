# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import re

from django.contrib.auth.models import User
from django.urls import reverse

from artex.fake import pending_dict
from runs.services import tool_input_sha256

from .base import FakeArtexTestCase

REFRESH = {'HTTP_X_BOARD_REFRESH': '1'}


def page_stamp(response):
    return re.search(r'data-stamp="([0-9a-f]+)"', response.content.decode()).group(1)


class RunPageApprovalTests(FakeArtexTestCase):
    """Held tool calls are decided on the run's own page, which then says when it is out of date."""

    def setUp(self):
        super().setUp()
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))
        self.run = self.active_run()
        self.held(1)
        self.url = reverse('runs:detail', args=[self.run.pk])

    def held(self, n):
        self.run.live = {'status': 'running', 'pending_approvals': n, 'synced_at': '2026-12-16T00:00:00Z'}
        self.run.save()

    def test_held_calls_are_listed_and_decided_on_the_run_page(self):
        p = pending_dict()
        self.fake.set_pending(p, pending_dict(id=6, task_id='99'))
        page = self.client.get(self.url)
        self.assertContains(page, 'Held tool calls')
        self.assertContains(page, 'approval 5')
        self.assertNotContains(page, 'approval 6')  # another task's call
        self.assertContains(page, f'name="run" value="{self.run.pk}"')
        r = self.client.post(reverse('runs:approvals'), {'approval_id': 5, 'input_sha256': tool_input_sha256(p),
                                                         'decision': 'deny', 'run': self.run.pk})
        self.assertRedirects(r, self.url, fetch_redirect_response=False)
        self.assertEqual(len(self.fake.decided()), 1)

    def test_nothing_is_asked_while_the_last_sync_saw_none(self):
        self.held(0)
        before = len(self.fake.requests())
        self.assertNotContains(self.client.get(self.url), 'Held tool calls')
        self.assertEqual(len(self.fake.requests()), before)

    def test_artex_down_falls_back_to_the_approvals_page(self):
        self.fake.stop()
        page = self.client.get(self.url)
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, 'They could not be listed here')
        self.assertContains(page, reverse('runs:approvals'))

    def test_stamp_changes_with_what_the_page_shows(self):
        first = page_stamp(self.client.get(self.url))
        self.assertEqual(page_stamp(self.client.get(self.url)), first)
        self.fake.set_pending(pending_dict(), pending_dict(id=6))
        self.held(2)
        self.assertNotEqual(page_stamp(self.client.get(self.url)), first)


class RefreshTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))

    def test_overview_refreshes_its_region(self):
        page = self.client.get(reverse('home'))
        self.assertContains(page, 'data-refresh="30"')
        self.assertContains(page, 'id="overview-live" data-live')
        self.assertNotContains(page, 'http-equiv="refresh"')

    def test_approvals_page_has_a_stamp(self):
        self.assertRegex(self.client.get(reverse('runs:approvals')).content.decode(), r'data-stamp="[0-9a-f]{16}"')

    def test_a_check_leaves_messages_for_the_next_page(self):
        r = self.client.post(reverse('runs:approvals'), {'approval_id': 'x'})
        self.assertEqual(r.status_code, 302)
        self.assertNotContains(self.client.get(reverse('home'), **REFRESH), 'nothing was sent')
        self.assertContains(self.client.get(reverse('runs:approvals')), 'nothing was sent')
