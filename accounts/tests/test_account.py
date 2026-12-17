# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import io
import re
from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core import mail
from django.test import Client
from django.core.management import call_command
from django.urls import reverse

from accounts import flow
from accounts.account import history
from audit.log import AuditError, Log, OutcomeNotLogged
from accounts.models import ExternalIdentity, LoginFailure, RecoveryCode, TOTPDevice

from .base import PASSWORD, AccountTestCase


class AccountPageTests(AccountTestCase):
    def setUp(self):
        super().setUp()
        self.secret = self.enrol()
        self.password_step()
        self.client.post(reverse('accounts:verify'), {'code': self.code(self.secret)})

    def test_page_shows_status_and_history(self):
        self.client.post(reverse('accounts:logout'))
        self.password_step(password='wrong')
        self.password_step()
        self.client.post(reverse('accounts:verify'), {'code': self.code(self.secret, 1)})
        r = self.client.get(reverse('accounts:account'))
        self.assertContains(r, 'An authenticator app has been confirmed')
        self.assertContains(r, 'Sign-in refused')
        self.assertContains(r, 'Signed in')
        self.assertContains(r, 'password+totp')
        self.assertNotContains(r, 'Turn off')

    def test_history_pairs_outcomes_with_their_attempts(self):
        log = Log('ops')
        log.write('auth.login', 'ops', 'attempt', {'method': 'password+totp', 'ip': '192.0.2.1'})
        log.write('auth.login', 'ops', 'error', error='disk full')
        log.write('auth.login', 'ops', 'denied', {'reason': 'wrong credentials', 'ip': '192.0.2.2'})
        log.write('auth.login', 'ops', 'attempt', {'method': 'sso+mfa', 'ip': '192.0.2.3'})
        log.write('auth.login', 'ops', 'ok')
        rows = history('ops')
        self.assertEqual([(r['what'], r['how'], r['ip']) for r in rows],
                         [('Signed in', 'sso+mfa', '192.0.2.3'), ('Sign-in refused', 'wrong credentials', '192.0.2.2')])

    def test_changing_two_step_ends_the_other_sessions(self):
        other = Client()
        other.force_login(self.user)
        session = other.session
        session[flow.METHOD] = 'password+totp'
        session.save()
        self.assertEqual(other.get(reverse('home')).status_code, 200)
        self.client.post(reverse('accounts:recovery'), {'current_password': PASSWORD})
        self.assertEqual(self.client.get(reverse('home')).status_code, 200, 'the session that made the change')
        self.assertEqual(other.get(reverse('home')).status_code, 302)
        self.assertNotIn('_auth_user_id', other.session)

    def test_header_links_to_it(self):
        self.assertContains(self.client.get(reverse('home')), reverse('accounts:account'))

    def test_new_recovery_codes_need_the_password(self):
        r = self.client.post(reverse('accounts:recovery'), {'current_password': 'wrong'})
        self.assertContains(r, 'That is not your current password')
        self.assertEqual(self.audit('auth.confirm')[-1]['phase'], 'denied')
        r = self.client.post(reverse('accounts:recovery'), {'current_password': PASSWORD})
        codes = re.findall(r'<li>([a-z2-9-]{19})</li>', r.content.decode())
        self.assertEqual(len(codes), 10)
        self.assertEqual(RecoveryCode.objects.filter(user=self.user).count(), 10)
        self.assertEqual(self.audit('auth.2fa.codes')[-1]['phase'], 'ok')

    def test_new_codes_are_shown_when_only_their_audit_outcome_is_lost(self):
        real = Log.do

        def do(log, action, *a, **kw):
            out = real(log, action, *a, **kw)
            if action == 'auth.2fa.codes':
                raise OutcomeNotLogged('disk full')
            return out
        with mock.patch.object(Log, 'do', do):
            r = self.client.post(reverse('accounts:recovery'), {'current_password': PASSWORD})
        self.assertEqual(len(re.findall(r'<li>([a-z2-9-]{19})</li>', r.content.decode())), 10)
        self.assertContains(r, 'the audit log could not record it')

    def test_nothing_is_checked_while_locked_out(self):
        for i in range(5):
            self.client.post(reverse('accounts:recovery'), {'current_password': f'wrong{i}'})
        failures = LoginFailure.objects.count()
        for password in ('still wrong', PASSWORD):
            r = self.client.post(reverse('accounts:recovery'), {'current_password': password})
            self.assertContains(r, 'Too many failed attempts')
            self.assertNotContains(r, 'That is not your current password')
        self.assertEqual(LoginFailure.objects.count(), failures)
        self.assertEqual(self.audit('auth.2fa.codes'), [])

    def test_replacing_honours_both_lockouts(self):
        self.client.get(reverse('accounts:replace'))
        new = self.client.session['ab_enrol']['secret']
        wrong = next(c for c in ('000000', '111111', '222222') if c not in {self.code(new, d) for d in (-1, 0, 1)})
        for _ in range(5):
            self.client.post(reverse('accounts:replace'), {'code': wrong, 'current_password': PASSWORD})
        failures = LoginFailure.objects.count()
        for password in ('nope', PASSWORD):
            r = self.client.post(reverse('accounts:replace'), {'code': self.code(new), 'current_password': password})
            self.assertContains(r, 'Too many failed attempts')
            self.assertNotContains(r, 'That is not your current password')
        self.assertEqual(LoginFailure.objects.count(), failures)
        LoginFailure.objects.all().delete()
        r = self.client.post(reverse('accounts:replace'), {'code': self.code(new), 'current_password': 'nope'})
        self.assertContains(r, 'That is not your current password')
        self.assertEqual(LoginFailure.objects.get().kind, LoginFailure.Kind.PASSWORD)
        self.assertEqual(self.audit('auth.confirm')[-1]['phase'], 'denied')

    def test_password_change_is_under_the_lockout(self):
        new = 'another long passphrase 2027'
        for i in range(5):
            r = self.client.post(reverse('accounts:password'), {
                'old_password': f'wrong{i}', 'new_password1': new, 'new_password2': new})
            self.assertEqual(r.status_code, 200)
        self.assertEqual(self.audit('auth.confirm')[-1]['detail']['reason'], 'wrong password')
        r = self.client.post(reverse('accounts:password'), {
            'old_password': PASSWORD, 'new_password1': new, 'new_password2': new})
        self.assertContains(r, 'Too many failed attempts')
        self.assertTrue(get_user_model().objects.get(pk=self.user.pk).check_password(PASSWORD))
        self.assertEqual(LoginFailure.objects.count(), 5)

    def test_turning_off_is_refused_while_required(self):
        r = self.client.post(reverse('accounts:disable'), {'current_password': PASSWORD})
        self.assertRedirects(r, reverse('accounts:account'))
        self.assertTrue(TOTPDevice.objects.filter(user=self.user).exists())

    def test_turning_off_when_optional(self):
        self.settings_override(REQUIRE_2FA=False)
        self.client.post(reverse('accounts:disable'), {'current_password': PASSWORD})
        self.assertFalse(TOTPDevice.objects.filter(user=self.user).exists())
        self.assertEqual(self.audit('auth.2fa.disable')[-1]['phase'], 'ok')

    def test_password_change_is_audited(self):
        new = 'another long passphrase 2027'
        r = self.client.post(reverse('accounts:password'), {
            'old_password': PASSWORD, 'new_password1': new, 'new_password2': new})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.audit('auth.password.change')[-1]['phase'], 'ok')
        self.assertTrue(get_user_model().objects.get(pk=self.user.pk).check_password(new))

    def test_logout_is_audited(self):
        self.client.post(reverse('accounts:logout'))
        self.assertEqual(self.audit('auth.logout')[-1]['actor'], 'operator')
        self.assertFalse(self.signed_in())


class AdminAuditTests(AccountTestCase):
    def setUp(self):
        super().setUp()
        self.settings_override(REQUIRE_2FA=False)
        self.admin = get_user_model().objects.create_superuser('root', 'root@example.test', PASSWORD)
        self.client.force_login(self.admin)

    def test_account_changes_are_audited_under_the_admin(self):
        self.client.post(reverse('admin:auth_group_add'), {'name': 'operators'})
        self.assertTrue(Group.objects.filter(name='operators').exists())
        entry = self.audit('admin.group.add')[-1]
        self.assertEqual((entry['actor'], entry['target']), ('root', 'operators'))
        group = Group.objects.get(name='operators')
        self.client.post(reverse('admin:auth_group_delete', args=[group.pk]), {'post': 'yes'})
        self.assertEqual(self.audit('admin.group.delete')[-1]['target'], 'operators')

    def test_admin_password_change_is_audited_or_undone(self):
        url = reverse('admin:auth_user_password_change', args=[self.user.pk])
        new = 'another long passphrase 42'
        with mock.patch.object(Log, 'write', side_effect=AuditError('disk full')), self.assertRaises(AuditError):
            self.client.post(url, {'password1': new, 'password2': new, 'usable_password': 'true'})
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(PASSWORD), 'password changed without an audit record')
        self.client.post(url, {'password1': new, 'password2': new, 'usable_password': 'true'})
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(new))
        self.assertEqual(self.audit('admin.user.change')[-1]['target'], 'operator')

    def test_reset_two_step_action(self):
        self.enrol()
        victim = Client()
        victim.force_login(self.user)
        victim.get(reverse('home'))
        r = self.client.post(reverse('admin:auth_user_changelist'),
                             {'action': 'reset_two_step', '_selected_action': [self.user.pk]})
        self.assertEqual(r.status_code, 302)
        self.assertFalse(TOTPDevice.objects.filter(user=self.user).exists())
        entry = self.audit('auth.2fa.reset')[-1]
        self.assertEqual((entry['actor'], entry['target'], entry['phase']), ('root', 'operator', 'ok'))
        self.assertEqual(victim.get(reverse('home')).status_code, 302, 'a reset ends the lost phone\'s sessions')

    def test_unlink_single_sign_on_action(self):
        ExternalIdentity.objects.create(user=self.user, issuer='https://id.example.test', subject='user-123')
        r = self.client.post(reverse('admin:auth_user_changelist'),
                             {'action': 'unlink_single_sign_on', '_selected_action': [self.user.pk, self.admin.pk]})
        self.assertEqual(r.status_code, 302)
        self.assertFalse(ExternalIdentity.objects.exists())
        entries = self.audit('auth.sso.unlink')
        self.assertEqual([(e['target'], e['phase']) for e in entries], [('operator', 'attempt'), ('operator', 'ok')])
        self.assertEqual(entries[0]['detail']['identities'], 'user-123 at https://id.example.test')

    def test_user_list_shows_two_step_status(self):
        self.enrol()
        r = self.client.get(reverse('admin:auth_user_changelist'))
        self.assertContains(r, 'authenticator')
        self.assertContains(r, 'not set up')

    def test_command_resets_for_a_lost_phone(self):
        self.enrol()
        self.settings_override(ACTOR='ops-console')
        out = io.StringIO()
        call_command('reset_two_factor', 'operator', stdout=out)
        self.assertIn('reset for operator', out.getvalue())
        self.assertFalse(TOTPDevice.objects.filter(user=self.user).exists())
        self.assertEqual(self.audit('auth.2fa.reset')[-1]['actor'], 'ops-console')


class PasswordResetTests(AccountTestCase):
    def test_off_without_email(self):
        self.settings_override(EMAIL_HOST='')
        self.assertEqual(self.client.get(reverse('accounts:reset')).status_code, 404)
        self.assertNotContains(self.client.get(reverse('accounts:login')), 'Forgotten your password')

    def test_reset_by_email_then_sign_in_still_needs_the_code(self):
        self.settings_override(EMAIL_HOST='smtp.example.test')
        secret = self.enrol()
        self.assertContains(self.client.get(reverse('accounts:login')), 'Forgotten your password')
        r = self.client.post(reverse('accounts:reset'), {'email': 'op@example.test'})
        self.assertRedirects(r, reverse('accounts:reset_sent'))
        self.assertEqual(len(mail.outbox), 1)
        link = re.search(r'http://testserver(/\S+)', mail.outbox[0].body).group(1)
        r = self.client.get(link)
        new = 'a different long passphrase'
        r = self.client.post(r['Location'], {'new_password1': new, 'new_password2': new})
        self.assertRedirects(r, reverse('accounts:reset_done'))
        self.assertEqual(self.audit('auth.password.reset')[-1]['phase'], 'ok')
        self.password_step(password=new)
        self.assertFalse(self.signed_in())
        self.client.post(reverse('accounts:verify'), {'code': self.code(secret)})
        self.assertEqual(self.client.session[flow.METHOD], 'password+totp')

    def test_unknown_address_gets_the_same_reply_and_requests_are_limited(self):
        self.settings_override(EMAIL_HOST='smtp.example.test')
        for _ in range(5):
            r = self.client.post(reverse('accounts:reset'), {'email': 'nobody@example.test'})
            self.assertRedirects(r, reverse('accounts:reset_sent'))
        self.assertEqual(len(mail.outbox), 0)
        r = self.client.post(reverse('accounts:reset'), {'email': 'nobody@example.test'})
        self.assertContains(r, 'Too many reset requests')


class AdminPrivilegeTests(AccountTestCase):
    def setUp(self):
        super().setUp()
        self.settings_override(REQUIRE_2FA=False)
        from django.contrib.auth.models import Permission
        self.helper = get_user_model().objects.create_user('helper', 'h@example.test', PASSWORD, is_staff=True)
        self.helper.user_permissions.add(*Permission.objects.filter(
            content_type__app_label='auth', codename__in=('change_user', 'view_user')))
        self.root = get_user_model().objects.create_superuser('root', 'root@example.test', PASSWORD)
        self.client.force_login(self.helper)

    def test_a_user_helper_cannot_grant_rights_or_touch_a_superuser(self):
        h = self.helper
        self.client.post(reverse('admin:auth_user_change', args=[h.pk]), {
            'username': 'helper', 'is_active': 'on', 'is_staff': 'on', 'is_superuser': 'on',
            'last_login_0': '', 'last_login_1': '', 'date_joined_0': '2026-01-01', 'date_joined_1': '00:00:00'})
        h.refresh_from_db()
        self.assertFalse(h.is_superuser)
        self.assertEqual(self.client.post(reverse('admin:auth_user_change', args=[self.root.pk]), {
            'username': 'root2'}).status_code, 403)
        self.client.post(reverse('admin:auth_user_changelist'),
                         {'action': 'reset_two_step', '_selected_action': [self.root.pk]})
        self.assertFalse(self.audit('auth.2fa.reset'))
