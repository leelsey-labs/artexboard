# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json
import time
import urllib.parse

from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.urls import reverse

from accounts import flow, oidc
from accounts.models import ExternalIdentity

from .base import AccountTestCase
from .idp import CLIENT_ID, CLIENT_SECRET, FakeIdP, b64


class SingleSignOnTests(AccountTestCase):
    def setUp(self):
        super().setUp()
        self.idp = FakeIdP().start()
        self.addCleanup(self.idp.stop)
        oidc.clear_cache()
        self.addCleanup(oidc.clear_cache)
        self.settings_override(OIDC_ISSUER=self.idp.issuer, OIDC_CLIENT_ID=CLIENT_ID,
                               OIDC_CLIENT_SECRET=CLIENT_SECRET, OIDC_USERNAME_CLAIM='email', OIDC_NAME='Example ID')

    def start(self):
        r = self.client.get(reverse('accounts:sso'))
        self.assertEqual(r.status_code, 302)
        url = r['Location']
        self.assertTrue(url.startswith(f'{self.idp.issuer}/authorize?'))
        return url, dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))

    def sign_in(self, make_token=None, state=None, **claims):
        url, q = self.start()
        c = {**self.idp.claims(q['nonce']), **claims}
        self.idp.issue('code-1', url, make_token(c) if make_token else self.idp.token(c))
        return self.client.get(reverse('accounts:sso_callback'), {'code': 'code-1', 'state': state or q['state']})

    def test_login_page_offers_it(self):
        self.assertContains(self.client.get(reverse('accounts:login')), 'Continue with Example ID')

    def test_first_sign_in_links_by_verified_email_then_asks_for_the_code(self):
        secret = self.enrol()
        r = self.sign_in()
        self.assertRedirects(r, reverse('accounts:verify'), fetch_redirect_response=False)
        self.assertFalse(self.signed_in())
        self.assertFalse(ExternalIdentity.objects.exists(), 'bound before the second step passed')
        self.client.post(reverse('accounts:verify'), {'code': self.code(secret)})
        self.assertEqual(self.client.session[flow.METHOD], 'sso+totp')
        identity = ExternalIdentity.objects.get()
        self.assertEqual((identity.user, identity.subject, identity.issuer), (self.user, 'user-123', self.idp.issuer))
        self.assertEqual(self.audit('auth.sso.link')[-1]['phase'], 'ok')
        request = self.idp.token_requests[-1]
        self.assertTrue(request['auth'].startswith('Basic '))
        self.assertNotIn('client_secret', request['form'])

    def test_a_failed_code_binds_nothing(self):
        self.enrol()
        self.sign_in(sub='attacker')
        self.client.post(reverse('accounts:verify'), {'code': '000000'})
        self.assertFalse(self.signed_in())
        self.assertFalse(ExternalIdentity.objects.exists())

    def test_an_identity_bound_meanwhile_is_refused_at_the_last_step(self):
        secret = self.enrol()
        self.sign_in()
        ExternalIdentity.objects.create(user=self.user, issuer=self.idp.issuer, subject='someone-else')
        r = self.client.post(reverse('accounts:verify'), {'code': self.code(secret)})
        self.assertContains(r, 'linked at this provider meanwhile')
        self.assertFalse(self.signed_in())
        self.assertEqual(list(ExternalIdentity.objects.values_list('subject', flat=True)), ['someone-else'])

    def test_an_account_has_one_identity_per_provider(self):
        ExternalIdentity.objects.create(user=self.user, issuer=self.idp.issuer, subject='one')
        with self.assertRaises(IntegrityError), transaction.atomic():
            ExternalIdentity.objects.create(user=self.user, issuer=self.idp.issuer, subject='two')

    def test_provider_mfa_counts_as_the_second_step(self):
        r = self.sign_in(amr=['pwd', 'mfa'])
        self.assertEqual(r.status_code, 302)
        self.assertTrue(self.signed_in())
        self.assertEqual(self.client.session[flow.METHOD], 'sso+mfa')

    def test_one_method_alone_is_not_mfa(self):
        for amr, mfa in ((['mfa'], True), (['pwd', 'otp'], True), (['face', 'hwk'], True), (['otp'], False),
                         (['hwk'], False), (['pwd', 'pin'], False), ('mfa', False), ([1, 'pwd'], False)):
            with self.subTest(amr=amr):
                self.assertEqual(oidc.has_mfa({'amr': amr}), mfa)
        self.enrol()
        r = self.sign_in(amr=['otp'])
        self.assertRedirects(r, reverse('accounts:verify'), fetch_redirect_response=False)
        self.assertFalse(self.signed_in())

    def test_a_pending_sso_sign_in_cannot_enrol_over_the_authenticator(self):
        self.enrol()
        self.sign_in(amr=['pwd'])
        r = self.client.get(reverse('accounts:enrol'))
        self.assertRedirects(r, reverse('accounts:login'), fetch_redirect_response=False)
        self.assertFalse(self.signed_in())

    def test_an_account_linked_at_the_provider_is_not_linked_again(self):
        ExternalIdentity.objects.create(user=self.user, issuer=self.idp.issuer, subject='user-123')
        r = self.sign_in(sub='someone-else', amr=['pwd', 'mfa'])
        self.assertContains(r, 'linked to another identity at this provider', status_code=403)
        self.assertFalse(self.signed_in())
        self.assertEqual(list(ExternalIdentity.objects.values_list('subject', flat=True)), ['user-123'])

    def test_later_sign_ins_match_the_subject_not_the_email(self):
        ExternalIdentity.objects.create(user=self.user, issuer=self.idp.issuer, subject='user-123')
        self.sign_in(amr=['mfa'], email='renamed@example.test')
        self.assertEqual(int(self.client.session['_auth_user_id']), self.user.pk)

    def test_unverified_or_unknown_email_is_refused(self):
        r = self.sign_in(email_verified=False)
        self.assertContains(r, 'has not verified this email', status_code=403)
        r = self.sign_in(email='stranger@example.test')
        self.assertContains(r, 'no single artexboard account', status_code=403)
        self.assertFalse(ExternalIdentity.objects.exists())
        self.assertEqual(self.audit('auth.login')[-1]['phase'], 'denied')

    def test_non_staff_accounts_are_refused(self):
        get_user_model().objects.filter(pk=self.user.pk).update(is_staff=False)
        self.assertContains(self.sign_in(amr=['mfa']), 'cannot use artexboard', status_code=403)

    def test_tampered_token_is_refused(self):
        def tamper(claims):
            head, _, sig = self.idp.token(claims).split('.')
            return f'{head}.{b64(json.dumps({**claims, "email": "other@example.test"}).encode())}.{sig}'

        self.assertContains(self.sign_in(make_token=tamper), 'signature is not valid', status_code=403)

    def test_unsigned_token_is_refused(self):
        def unsigned(claims):
            head = b64(json.dumps({'alg': 'none'}).encode())
            return f'{head}.{b64(json.dumps(claims).encode())}.'

        self.assertContains(self.sign_in(make_token=unsigned), 'not signed with RS256', status_code=403)

    def test_claims_are_checked(self):
        now = int(time.time())
        cases = ({'aud': 'someone-else'}, 'another client'), ({'exp': now - 120}, 'expired'), \
            ({'iss': 'https://evil.example'}, 'another issuer'), ({'nonce': 'replayed'}, 'does not belong'), \
            ({'aud': [CLIENT_ID, 'other'], 'azp': 'other'}, 'another client')
        for claims, message in cases:
            with self.subTest(message=message):
                self.assertContains(self.sign_in(**claims), message, status_code=403)
        self.assertFalse(self.signed_in())

    def test_state_must_match_and_is_used_once(self):
        self.assertContains(self.sign_in(state='forged'), 'does not match this browser', status_code=403)
        r = self.client.get(reverse('accounts:sso_callback'), {'code': 'code-1', 'state': 'x'})
        self.assertContains(r, 'expired or was started in another browser', status_code=403)

    def test_non_ascii_state_is_refused(self):
        self.start()
        r = self.client.get(reverse('accounts:sso_callback'), {'code': 'x', 'state': 'é'})
        self.assertContains(r, 'does not match this browser', status_code=403)
        self.assertEqual(self.audit('auth.login')[-1]['phase'], 'denied')

    def test_provider_error_is_shown(self):
        self.start()
        r = self.client.get(reverse('accounts:sso_callback'), {'error': 'access_denied'})
        self.assertContains(r, 'refused the sign-in (access_denied)', status_code=403)

    def test_discovery_must_name_the_configured_issuer(self):
        self.settings_override(OIDC_ISSUER=self.idp.issuer + '/')
        r = self.client.get(reverse('accounts:sso'))
        self.assertContains(r, 'names a different issuer', status_code=502)

    def test_plain_http_is_refused_off_loopback(self):
        with self.assertRaisesMessage(oidc.OIDCError, 'must use https'):
            oidc._https('http://idp.example.test', 'issuer')
        self.assertEqual(oidc._https('http://127.0.0.1:9', 'issuer'), 'http://127.0.0.1:9')

    def test_weak_or_mismatched_keys_fail(self):
        n, e, _ = self.idp.key
        jwk = {'n': b64(n.to_bytes(256)), 'e': b64(e.to_bytes(3))}
        sig = b'\x00' * 256
        self.assertFalse(oidc.verify_rs256(b'data', sig, jwk))
        self.assertFalse(oidc.verify_rs256(b'data', sig, {'n': b64((2 ** 1023 + 1).to_bytes(128)), 'e': 'AQAB'}))
