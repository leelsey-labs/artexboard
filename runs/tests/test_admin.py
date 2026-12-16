# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.contrib.auth.models import Permission, User
from django.urls import reverse

from artex.fake import activity_dict, pending_dict
from runs.models import Finding, Question, Run
from runs.services import sync, tool_input_sha256

from .base import ACTOR, FakeArtexTestCase


class AdminTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.admin = User.objects.create_superuser('ops', password='x' * 16)
        self.client.force_login(self.admin)

    def viewer(self):
        u = User.objects.create_user('viewer', password='x' * 16, is_staff=True)
        u.user_permissions.add(*Permission.objects.filter(codename__in=('view_run', 'view_finding')))
        self.client.force_login(u)

    def test_pages_render(self):
        run = self.start()
        for name, args in (('runs_run_changelist', []), ('runs_run_change', [run.pk]), ('runs_run_start', []),
                           ('runs_run_approvals', []), ('runs_run_extend', [run.pk]), ('runs_run_stop', [run.pk]),
                           ('runs_run_publish', [run.pk]), ('runs_question_changelist', []),
                           ('runs_finding_changelist', []), ('runs_checkprofile_changelist', []),
                           ('scheduler_schedule_changelist', []), ('reports_report_changelist', [])):
            self.assertEqual(self.client.get(reverse(f'admin:{name}', args=args)).status_code, 200, name)

    def test_start_run(self):
        r = self.client.post(reverse('admin:runs_run_start'), {
            'profile': self.profile.pk, 'base_url': 'https://app.example.test', 'hosts': '',
            'root_domain': 'example.test', 'engagement': 'acme-2026'})
        self.assertEqual(r.status_code, 302)
        run = self.only_run()
        self.assertEqual(run.state, Run.State.ACTIVE)
        self.assertEqual(run.started_by, 'ops')
        self.assertIn('"actor":"ops"', self.audit_text())

    def test_viewer_cannot_control(self):
        run = self.start()
        self.viewer()
        self.assertEqual(self.client.get(reverse('admin:runs_run_start')).status_code, 403)
        self.assertEqual(self.client.post(reverse('admin:runs_run_stop', args=[run.pk]),
                                          {'reason': 'done'}).status_code, 403)
        self.assertEqual(self.client.get(reverse('admin:runs_run_approvals')).status_code, 200)

    def test_decide_needs_matching_hash(self):
        p = pending_dict()
        self.fake.set_pending(p)
        url = reverse('admin:runs_run_approvals')
        page = self.client.get(url)
        self.assertNotContains(page, '\x1b')
        self.client.post(url, {'approval_id': 5, 'input_sha256': '0' * 64, 'decision': 'allow'})
        self.assertEqual(self.fake.decided(), set())
        self.client.post(url, {'approval_id': 5, 'input_sha256': tool_input_sha256(p), 'decision': 'deny'})
        self.assertEqual(len(self.fake.decided()), 1)

    def test_answer_question(self):
        run = self.start()
        self.fake.set_intent(7, 'paused')
        self.fake.add_activity(activity_dict(kind='user', intent_id='7',
                                             summary='OPERATOR INPUT REQUESTED: <b>OTP?</b>'))
        sync(run.key)
        q = Question.objects.get(run=run)
        page = self.client.get(reverse('admin:runs_question_answer', args=[q.pk]))
        self.assertContains(page, '&lt;b&gt;OTP?&lt;/b&gt;')
        self.client.post(reverse('admin:runs_question_answer', args=[q.pk]), {'message': '123456'})
        q.refresh_from_db()
        self.assertTrue(q.answered)
        self.assertEqual(q.answered_by, 'ops')
        self.assertNotIn('123456', self.audit_text())

    def test_triage(self):
        run = self.start()
        self.fake.set_findings({'id': 9, 'finding_id': '9', 'name': 'SQLi'})
        sync(run.key)
        f = Finding.objects.get(run=run)
        self.client.post(reverse('admin:runs_finding_triage', args=[f.pk]), {
            'cvss': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'cwe': 'CWE-89', 'owasp': '', 'exclude': '',
            'note': ''})
        f.refresh_from_db()
        self.assertEqual(f.cvss_score, 9.8)
        self.assertEqual(f.cwe, ['CWE-89'])
        self.assertEqual(f.triaged_by, 'ops')


class OverviewTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))

    def test_index_shows_waiting_work(self):
        run = self.start()
        Run.objects.filter(pk=run.pk).update(
            live={'status': 'running', 'pending_approvals': 2, 'open_questions': 1, 'guards_ok': False,
                  'synced_at': '2026-12-16T00:00:00Z'})
        Question.objects.create(run=run, seq=1, intent_id='7', text='OPERATOR INPUT REQUESTED: <script>x</script>')
        page = self.client.get(reverse('admin:index')).content.decode()
        guard, held, asked = (page.index(t) for t in ('Guardrail broken', '2 tool calls held', 'Question'))
        self.assertLess(guard, held)
        self.assertLess(held, asked)
        self.assertIn(reverse('admin:runs_run_approvals'), page)
        self.assertIn(reverse('admin:runs_question_answer', args=[Question.objects.get().pk]), page)
        self.assertIn('&lt;script&gt;x&lt;/script&gt;', page)
        self.assertNotIn('<script>x', page)
        self.assertNotIn('OPERATOR INPUT REQUESTED', page)
        self.assertIn(run.key, page)
        self.assertIn('task.create', page)
        self.assertIn('not running', page)

    def test_index_says_when_nothing_waits(self):
        self.assertContains(self.client.get(reverse('admin:index')), 'Nothing is waiting on you.')

    def test_index_hides_overview_without_view_permission(self):
        u = User.objects.create_user('nobody', password='x' * 16, is_staff=True)
        self.client.force_login(u)
        page = self.client.get(reverse('admin:index'))
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, 'board-overview')


class DaemonTests(FakeArtexTestCase):
    def test_once_syncs_active_runs(self):
        import io

        from scheduler.daemon import Daemon
        run = self.start()
        self.fake.set_findings({'id': 9, 'finding_id': '9', 'name': 'SQLi'})
        out = io.StringIO()
        Daemon(actor=ACTOR, tick=1, sync_every=1, grace=60, out=out).once()
        self.assertEqual(Finding.objects.filter(run=run).count(), 1)
        self.assertIn('1 new finding(s)', out.getvalue())
