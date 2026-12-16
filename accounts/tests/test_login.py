# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import time
from unittest import mock

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import RequestFactory
from django.urls import reverse

from accounts import audit, flow, throttle, totp
from accounts.models import LoginFailure, RecoveryCode, TOTPDevice
from audit.log import AuditError, OutcomeNotLogged

from .base import PASSWORD, AccountTestCase


class PasswordAndCodeTests(AccountTestCase):
    def test_password_then_code_signs_in_and_is_audited(self):
        secret = self.enrol()
        r = self.password_step()
        self.assertRedirects(r, reverse('accounts:verify'), fetch_redirect_response=False)
        self.assertFalse(self.signed_in())
        r = self.client.post(reverse('accounts:verify'), {'code': self.code(secret)})
        self.assertRedirects(r, reverse('home'), fetch_redirect_response=False)
        self.assertTrue(self.signed_in())
        self.assertEqual(self.client.session[flow.METHOD], 'password+totp')
        login = self.audit('auth.login')
        self.assertEqual([e['phase'] for e in login], ['attempt', 'ok'])
        self.assertEqual(login[0]['detail']['method'], 'password+totp')

    def test_wrong_password_is_generic_and_recorded(self):
        r = self.password_step(password='nope')
        self.assertContains(r, 'Enter the correct username and password')
        self.assertFalse(self.signed_in())
        self.assertEqual(self.audit('auth.login')[0]['phase'], 'denied')
        self.assertEqual(self.audit('auth.login')[0]['actor'], 'anonymous')
        r = self.password_step(username='nobody')
        self.assertContains(r, 'Enter the correct username and password')

    def test_non_staff_cannot_sign_in(self):
        get_user_model().objects.create_user('guest', password=PASSWORD)
        r = self.password_step(username='guest')
        self.assertContains(r, 'Enter the correct username and password')
        self.assertNotIn(flow.PENDING, self.client.session)

    def test_a_code_works_once(self):
        secret = self.enrol()
        code = self.code(secret)
        self.password_step()
        self.client.post(reverse('accounts:verify'), {'code': code})
        self.client.post(reverse('accounts:logout'))
        self.password_step()
        r = self.client.post(reverse('accounts:verify'), {'code': code})
        self.assertContains(r, 'That code is not valid')
        self.assertFalse(self.signed_in())

    def test_recovery_code_works_once(self):
        self.enrol()
        RecoveryCode.objects.create(user=self.user, digest=totp.recovery_digest('abcd-efgh-jkmn-pqrs'))
        self.password_step()
        r = self.client.post(reverse('accounts:verify'), {'code': 'ABCD EFGH JKMN PQRS'})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.client.session[flow.METHOD], 'password+recovery')
        self.client.post(reverse('accounts:logout'))
        self.password_step()
        r = self.client.post(reverse('accounts:verify'), {'code': 'abcd-efgh-jkmn-pqrs'})
        self.assertContains(r, 'That code is not valid')

    def test_verify_without_a_password_step_goes_back_to_sign_in(self):
        r = self.client.get(reverse('accounts:verify'))
        self.assertRedirects(r, reverse('accounts:login'), fetch_redirect_response=False)

    def test_pending_sign_in_lapses(self):
        secret = self.enrol()
        self.password_step()
        session = self.client.session
        session[flow.PENDING]['at'] = time.time() - flow.PENDING_SECONDS - 1
        session.save()
        r = self.client.post(reverse('accounts:verify'), {'code': self.code(secret)})
        self.assertRedirects(r, reverse('accounts:login'), fetch_redirect_response=False)
        self.assertFalse(self.signed_in())

    def test_next_must_stay_on_this_site(self):
        secret = self.enrol()
        self.password_step(next_url='https://evil.example/')
        r = self.client.post(reverse('accounts:verify'), {'code': self.code(secret)})
        self.assertEqual(r['Location'], reverse('home'))
        self.client.post(reverse('accounts:logout'))
        self.password_step(next_url='/runs/')
        r = self.client.post(reverse('accounts:verify'), {'code': self.code(secret, 1)})
        self.assertEqual(r['Location'], '/runs/')

    def test_no_second_factor_when_not_required(self):
        self.settings_override(REQUIRE_2FA=False)
        r = self.password_step()
        self.assertEqual(r.status_code, 302)
        self.assertTrue(self.signed_in())
        self.assertEqual(self.client.session[flow.METHOD], 'password')

    def test_a_broken_audit_log_refuses_sign_in(self):
        self.settings_override(REQUIRE_2FA=False)
        self.audit_path.write_text('{"seq":1')
        r = self.password_step()
        self.assertEqual(r.status_code, 503)
        self.assertContains(r, 'audit log cannot be written', status_code=503)
        self.assertFalse(self.signed_in())

    def test_password_sign_in_can_be_turned_off(self):
        self.settings_override(PASSWORD_LOGIN=False, OIDC_ISSUER='https://idp.example.test')
        r = self.client.get(reverse('accounts:login'))
        self.assertNotContains(r, 'name="password"')
        r = self.password_step()
        self.assertEqual(r.status_code, 403)
        self.assertFalse(self.signed_in())


class LockoutTests(AccountTestCase):
    def test_five_failures_lock_the_account_from_that_address(self):
        for _ in range(4):
            self.assertEqual(self.password_step(password='wrong').status_code, 200)
        r = self.password_step(password='wrong')
        self.assertEqual(r.status_code, 429)
        r = self.password_step()
        self.assertContains(r, 'Too many failed attempts', status_code=429)
        self.assertNotIn(flow.PENDING, self.client.session)
        self.assertEqual(self.audit('auth.login')[-1]['detail']['reason'], 'locked out')
        LoginFailure.objects.all().delete()
        self.assertEqual(self.password_step().status_code, 302)

    def test_an_attempt_is_counted_before_its_password_is_checked(self):
        seen = []

        def authenticate(request, **kw):
            seen.append(LoginFailure.objects.count())  # what a concurrent attempt would see
        with mock.patch('accounts.views.authenticate', side_effect=authenticate):
            self.password_step()
        self.assertEqual(seen, [1])

    def test_attempts_while_locked_out_are_audited(self):
        for _ in range(5):
            self.password_step(password='wrong')
        before = len(self.audit('auth.login'))
        self.password_step()
        self.assertEqual(len(self.audit('auth.login')), before + 1)
        self.assertEqual(self.audit('auth.login')[-1]['detail']['reason'], 'locked out')

    def test_an_ipv6_host_is_counted_by_its_block(self):
        for i in range(5):
            self.password_step(password='wrong', REMOTE_ADDR=f'2001:db8:1:2::{i + 1}')
        self.assertContains(self.password_step(REMOTE_ADDR='2001:db8:1:2:ffff::9'), 'Too many failed attempts',
                            status_code=429)
        self.assertEqual(self.password_step(REMOTE_ADDR='2001:db8:1:3::1').status_code, 302)

    def test_other_addresses_are_limited_more_loosely(self):
        for _ in range(5):
            self.password_step(password='wrong', REMOTE_ADDR='192.0.2.1')
        r = self.client.post(reverse('accounts:login'), {'username': 'operator', 'password': PASSWORD},
                             REMOTE_ADDR='192.0.2.2')
        self.assertEqual(r.status_code, 302)

    def test_codes_are_limited_too(self):
        secret = self.enrol()
        self.password_step()
        for _ in range(5):
            self.client.post(reverse('accounts:verify'), {'code': '000000'})
        r = self.client.post(reverse('accounts:verify'), {'code': self.code(secret)})
        self.assertContains(r, 'Too many failed attempts')
        self.assertFalse(self.signed_in())

    def test_unreadable_addresses_share_one_count(self):
        self.settings_override(BEHIND_PROXY=True)
        for i in range(20):
            self.client.post(reverse('accounts:login'), {'username': f'u{i}', 'password': 'x'},
                             HTTP_X_FORWARDED_FOR='unknown')
        r = self.password_step(HTTP_X_FORWARDED_FOR='unknown')
        self.assertContains(r, 'Too many failed attempts', status_code=429)
        self.assertEqual(self.password_step(HTTP_X_FORWARDED_FOR='192.0.2.7').status_code, 302)

    def test_a_port_on_the_forwarded_address_is_dropped(self):
        self.settings_override(BEHIND_PROXY=True)
        rf = RequestFactory()
        for forwarded, ip in (('198.51.100.1, 203.0.113.5:4711', '203.0.113.5'), ('[2001:db8::1]:443', '2001:db8::1'),
                              ('2001:db8::2', '2001:db8::2'), ('junk', None)):
            self.assertEqual(throttle.client_ip(rf.get('/', HTTP_X_FORWARDED_FOR=forwarded)), ip)

    def test_success_clears_only_its_own_count(self):
        self.password_step(password='wrong')
        self.password_step(password='wrong', REMOTE_ADDR='192.0.2.9')
        self.settings_override(REQUIRE_2FA=False)
        self.password_step()
        self.assertEqual(list(LoginFailure.objects.values_list('ip', flat=True)), ['192.0.2.9'])


class EnrolmentTests(AccountTestCase):
    def test_required_enrolment_during_sign_in(self):
        r = self.password_step()
        self.assertRedirects(r, reverse('accounts:enrol'), fetch_redirect_response=False)
        r = self.client.get(reverse('accounts:enrol'))
        self.assertContains(r, '<svg')
        self.assertFalse(self.signed_in())
        secret = self.client.session['ab_enrol']['secret']
        r = self.client.post(reverse('accounts:enrol'), {'code': '123456' if self.code(secret) != '123456'
                                                         else '654321'})
        self.assertContains(r, 'That code is not valid')
        r = self.client.post(reverse('accounts:enrol'), {'code': self.code(secret)})
        self.assertContains(r, 'Save your recovery codes')
        self.assertTrue(self.signed_in())
        self.assertEqual(self.client.session[flow.METHOD], 'password+totp')
        self.assertEqual(TOTPDevice.objects.get(user=self.user).secret, secret)
        self.assertEqual(RecoveryCode.objects.filter(user=self.user).count(), 10)
        self.assertEqual(self.audit('auth.2fa.enrol')[-1]['phase'], 'ok')

    def test_codes_are_shown_when_the_sign_in_after_enrolment_fails(self):
        self.password_step()
        self.client.get(reverse('accounts:enrol'))
        secret = self.client.session['ab_enrol']['secret']
        with mock.patch('accounts.flow.complete', side_effect=AuditError('disk full')):
            r = self.client.post(reverse('accounts:enrol'), {'code': self.code(secret)})
        self.assertEqual(len(r.context['codes']), 10)
        self.assertContains(r, 'Your authenticator is set up: sign in again with it.')
        self.assertContains(r, f'href="{reverse("accounts:login")}"')
        self.assertFalse(self.signed_in())

    def test_codes_are_shown_when_only_their_audit_outcome_is_lost(self):
        self.password_step()
        self.client.get(reverse('accounts:enrol'))
        secret = self.client.session['ab_enrol']['secret']
        real = audit.done

        def done(actor, action, *a):
            if action == 'auth.2fa.enrol':
                real(actor, action, *a)
                raise OutcomeNotLogged('disk full')
            return real(actor, action, *a)
        with mock.patch('accounts.audit.done', side_effect=done):
            r = self.client.post(reverse('accounts:enrol'), {'code': self.code(secret)})
        self.assertEqual(len(r.context['codes']), 10)
        self.assertContains(r, 'the audit log could not record it')
        self.assertTrue(self.signed_in())

    def test_enrolment_is_closed_to_an_account_that_has_an_authenticator(self):
        for required in (True, False):
            with self.subTest(required=required):
                self.settings_override(REQUIRE_2FA=required)
                self.client.logout()
                if not TOTPDevice.objects.exists():
                    self.enrol()
                old = TOTPDevice.objects.get(user=self.user).secret
                self.assertRedirects(self.password_step(), reverse('accounts:verify'), fetch_redirect_response=False)
                r = self.client.get(reverse('accounts:enrol'))
                self.assertRedirects(r, reverse('accounts:login'), fetch_redirect_response=False)
                self.assertNotIn('ab_enrol', self.client.session)
                self.client.post(reverse('accounts:enrol'), {'code': self.code(totp.new_secret())})
                self.assertFalse(self.signed_in())
                self.assertEqual(TOTPDevice.objects.get(user=self.user).secret, old)
        self.assertEqual(self.audit('auth.2fa.replace'), [])

    def test_verify_is_closed_to_a_sign_in_sent_to_enrolment(self):
        self.password_step()
        self.assertRedirects(self.client.post(reverse('accounts:verify'), {'code': '123456'}),
                             reverse('accounts:login'), fetch_redirect_response=False)

    def test_the_session_key_changes_after_the_password(self):
        self.client.get(reverse('accounts:login'))
        self.client.session.save()
        planted = self.client.cookies[settings.SESSION_COOKIE_NAME].value
        self.password_step()
        self.assertNotEqual(self.client.cookies[settings.SESSION_COOKIE_NAME].value, planted)
        self.assertIn(flow.PENDING, self.client.session)

    def test_replacing_needs_the_password_and_keeps_the_old_app_until_confirmed(self):
        old = self.enrol()
        self.client.force_login(self.user)
        self.settings_override(REQUIRE_2FA=False)
        self.client.get(reverse('accounts:replace'))
        new = self.client.session['ab_enrol']['secret']
        r = self.client.post(reverse('accounts:replace'), {'code': self.code(new), 'current_password': 'wrong'})
        self.assertContains(r, 'That is not your current password')
        self.assertEqual(TOTPDevice.objects.get(user=self.user).secret, old)
        r = self.client.post(reverse('accounts:replace'), {'code': self.code(new), 'current_password': PASSWORD})
        self.assertContains(r, 'Save your recovery codes')
        self.assertEqual(TOTPDevice.objects.get(user=self.user).secret, new)
        self.assertEqual(self.audit('auth.2fa.replace')[-1]['phase'], 'ok')


class SessionTests(AccountTestCase):
    def test_sessions_without_a_second_factor_are_signed_out(self):
        self.client.force_login(self.user)
        r = self.client.get(reverse('home'))
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r['Location'].startswith(reverse('accounts:login')))
        self.assertFalse(self.signed_in())
        self.assertEqual(self.audit('auth.logout')[-1]['actor'], 'operator')

    def test_admin_pages_carry_a_content_security_policy(self):
        r = self.client.get(reverse('accounts:login'))
        csp = r['Content-Security-Policy']
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn('unsafe-inline', csp)
