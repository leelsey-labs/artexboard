# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from unittest import mock

from django.contrib import messages
from django.contrib.auth.models import Permission, User
from django.urls import reverse

from artex.fake import finding_dict
from audit.log import OutcomeNotLogged
from runs.models import CheckProfile, Finding, Run
from reports.publish import publish
from runs.services import start_run, sync
from scheduler.models import Schedule

from .base import FakeArtexTestCase


class AppPageTests(FakeArtexTestCase):
    """The board's own pages, outside the Django admin."""

    def setUp(self):
        super().setUp()
        self.ops = User.objects.create_superuser('ops', password='x' * 16)
        self.client.force_login(self.ops)

    def user(self, *codenames, staff=True):
        u = User.objects.create_user('staff', password='x' * 16, is_staff=staff)
        u.user_permissions.add(*Permission.objects.filter(codename__in=codenames))
        self.client.force_login(u)
        return u

    def test_pages_render(self):
        run = self.start()
        self.fake.set_findings(finding_dict(id=9, finding_id='9', name='SQLi', severity='high'))
        sync(run.key)
        s = Schedule.objects.create(slug='weekly', profile=self.profile, cron='0 2 * * 1',
                                    base_url='https://app.example.test', engagement='acme-2026')
        unrun = CheckProfile.objects.create(slug='spare', version=1, goal_template='Test {{ base_url }}',
                                            timeout_seconds=600)
        for name, args in (('home', []), ('runs:profile', [self.profile.pk]), ('runs:profile_add', []),
                           ('runs:profile_edit', [unrun.pk]), ('runs:profile_version', [self.profile.pk]),
                           ('runs:finding', [Finding.objects.get().pk]), ('scheduler:add', []),
                           ('scheduler:edit', [s.pk]), ('artex:connection', []), ('llm:list', []),
                           ('search:search', []), ('accounts:account', []), ('accounts:password', [])):
            r = self.client.get(reverse(name, args=args))
            self.assertEqual(r.status_code, 200, name)
            self.assertContains(r, 'class="topbar"', msg_prefix=name)

    def test_artex_text_is_shown_inert(self):
        bidi = 'ok\u202egnp.exe\x1b[31m'
        run = self.start()
        Run.objects.filter(pk=run.pk).update(artex_report=bidi, live={'planning': bidi, 'planning_reason': bidi,
                                                                      'llm_active': bidi, 'llm_failover_reason': bidi})
        f = Finding.objects.create(run=run, finding_id='1', data={'summary': bidi, 'evidence': bidi, 'report': bidi})
        for page in (self.client.get(reverse('runs:detail', args=[run.pk])),
                     self.client.get(reverse('runs:finding', args=[f.pk]))):
            text = page.content.decode()
            self.assertNotIn('\u202e', text)
            self.assertNotIn('\x1b', text)

    def test_pages_need_a_signed_in_staff_account(self):
        url = reverse('runs:list')
        self.client.logout()
        r = self.client.get(url)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r['Location'], f'{reverse("accounts:login")}?next={url}')
        self.user('view_run', staff=False)
        self.assertEqual(self.client.get(url).status_code, 403)

    def test_error_pages_use_the_board_layout(self):
        self.assertContains(self.client.get('/runs/999999/'), 'Page not found', status_code=404)
        self.user()
        self.assertContains(self.client.get(reverse('runs:list')), 'You do not have access', status_code=403)

    def test_a_scheduled_profile_needs_start_run_to_change(self):
        spare = CheckProfile.objects.create(slug='spare', version=1, goal_template='Test {{ base_url }}',
                                            timeout_seconds=600)
        Schedule.objects.create(slug='weekly', profile=spare, cron='0 2 * * 1',
                                base_url='https://app.example.test', engagement='acme-2026')
        url = reverse('runs:profile_edit', args=[spare.pk])
        u = self.user('change_checkprofile', 'view_checkprofile')
        self.assertEqual(self.client.get(url).status_code, 403)
        u.user_permissions.add(Permission.objects.get(codename='start_run'))
        self.client.force_login(User.objects.get(pk=u.pk))
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_menu_follows_permissions(self):
        self.user('view_run')
        page = self.client.get(reverse('runs:list')).content.decode()
        self.assertIn(reverse('runs:approvals'), page)
        self.assertNotIn(reverse('llm:list'), page)
        self.assertNotIn(reverse('admin:index'), page)
        self.assertEqual(self.client.get(reverse('llm:list')).status_code, 403)

    def test_links_follow_permissions(self):
        run = self.start()
        publish(run, 'ops', draft=True)
        self.user('view_run')
        self.assertNotContains(self.client.get(reverse('runs:detail', args=[run.pk])),
                               reverse('runs:profile', args=[run.profile.pk]))
        User.objects.filter(username='staff').delete()
        self.user('view_report')
        self.assertNotContains(self.client.get(reverse('reports:list')), reverse('runs:detail', args=[run.pk]))

    def test_bulk_control_asks_first(self):
        self.start()
        page = self.client.get(reverse('runs:list')).content.decode()
        self.assertIn('data-confirm="Pause the ARTEX tasks of the selected runs ({count})?"', page)
        self.assertNotIn('value="sync" data-confirm', page)

    def test_run_list_filters_and_bulk_sync(self):
        run = self.start()
        self.assertContains(self.client.get(reverse('runs:list'), {'state': 'active'}), run.key)
        self.assertNotContains(self.client.get(reverse('runs:list'), {'state': 'finished'}), run.key)
        self.fake.set_findings(finding_dict(id=9, finding_id='9', name='SQLi'))
        self.client.post(reverse('runs:bulk'), {'action': 'sync', 'pk': [run.pk]})
        self.assertEqual(Finding.objects.filter(run=run).count(), 1)
        self.assertEqual(self.client.post(reverse('runs:bulk'), {'action': 'delete'}).status_code, 404)
        self.user('view_run')
        r = self.client.post(reverse('runs:bulk'), {'action': 'pause', 'pk': [run.pk]})
        self.assertEqual(r.status_code, 403)

    def test_bulk_action_whose_outcome_is_unlogged_warns(self):
        run = self.start()
        with mock.patch('runs.services.pause', side_effect=OutcomeNotLogged('paused, outcome not logged')):
            r = self.client.post(reverse('runs:bulk'), {'action': 'pause', 'pk': [run.pk]}, follow=True)
        [m] = list(r.context['messages'])
        self.assertEqual(m.level, messages.WARNING)
        self.assertIn(run.key, m.message)

    def test_publish_refused_by_the_report_is_shown(self):
        run = self.start()
        other = start_run('ops', self.profile, 'https://app.example.test', root_domain='example.test',
                          engagement='other-2026')
        r = self.client.post(reverse('runs:publish', args=[run.pk]), {'draft': 'on', 'baseline': other.key})
        self.assertEqual(r.status_code, 200)
        self.assertIn('belongs to another engagement', ' '.join(m.message for m in r.context['messages']))

    def test_profile_that_has_run_is_kept_and_versioned(self):
        self.start()
        r = self.client.get(reverse('runs:profile_edit', args=[self.profile.pk]))
        self.assertRedirects(r, reverse('runs:profile', args=[self.profile.pk]))
        form = self.client.get(reverse('runs:profile_version', args=[self.profile.pk])).context['form']
        data = {k: v for k, v in form.initial.items() if v is not None}
        data.update({k: form[k].value() for k in ('coverage_risk_classes', 'llm_profiles', 'intercept_rules', 'scope')})
        data = {k: v for k, v in data.items() if v is not False}
        r = self.client.post(reverse('runs:profile_version', args=[self.profile.pk]), data)
        new = CheckProfile.objects.get(slug=self.profile.slug, version=self.profile.version + 1)
        self.assertRedirects(r, reverse('runs:profile', args=[new.pk]))
        self.assertIn('"action":"profile.create"', self.audit_text())

    def test_schedule_delete_is_audited(self):
        s = Schedule.objects.create(slug='weekly', profile=self.profile, cron='0 2 * * 1',
                                    base_url='https://app.example.test', engagement='acme-2026')
        self.assertEqual(self.client.get(reverse('scheduler:delete', args=[s.pk])).status_code, 405)
        self.client.post(reverse('scheduler:delete', args=[s.pk]))
        self.assertFalse(Schedule.objects.exists())
        self.assertIn('"action":"schedule.delete"', self.audit_text())


class AdminSiteTests(FakeArtexTestCase):
    """The Django admin keeps accounts only, and signs in and out through the board's pages."""

    def test_admin_holds_accounts_only(self):
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))
        page = self.client.get(reverse('admin:index'))
        self.assertEqual(page.status_code, 200)
        apps = {a['app_label'] for a in page.context['app_list']}
        self.assertEqual(apps, {'auth', 'accounts'})

    def test_admin_sign_in_and_out_go_through_the_board(self):
        r = self.client.get(reverse('admin:index'))
        self.assertEqual(r.status_code, 302)
        r = self.client.get(r['Location'])
        self.assertTrue(r['Location'].startswith(reverse('accounts:login')))
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))
        r = self.client.post(reverse('admin:logout'))
        self.assertContains(r, 'Signed out')
        self.assertNotIn('_auth_user_id', self.client.session)
        self.assertEqual(self.client.get(reverse('accounts:logout')).status_code, 405)
