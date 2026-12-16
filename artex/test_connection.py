# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import io
import json
import stat
from unittest import mock

from django.contrib.auth.models import Permission, User
from django.urls import reverse

from artex import connection
from artex.client import APIError, ArtexError, Client
from artex.connection import BOARD, ENVIRONMENT
from artex.fake import SETUP_TOKEN
from artex.models import Connection
from runs.services import ServiceError, writer
from runs.tests.base import ACTOR, FakeArtexTestCase
from scheduler.daemon import Daemon


class ConnectionTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.secret = self.tmp / 'artex-secret.json'

    def save(self, password=''):
        return connection.set_address(ACTOR, self.fake.url, password)

    def test_environment_until_an_address_is_saved(self):
        conf = connection.current()
        self.assertEqual((conf.source, conf.url, conf.password), (ENVIRONMENT, self.fake.url, self.fake.password))
        self.save()
        conf = connection.current()
        self.assertEqual((conf.source, conf.url, conf.password, conf.allowed), (BOARD, self.fake.url, '', ()))
        with self.assertRaisesMessage(ArtexError, 'no ARTEX password is saved'):
            Client.from_settings()

    def test_password_is_checked_and_kept_for_its_address_only(self):
        with self.assertRaises(APIError):
            self.save('wrong-password-1')
        self.assertFalse(self.secret.exists())
        self.assertFalse(Connection.objects.exists())
        self.save(self.fake.password)
        self.assertEqual(stat.S_IMODE(self.secret.stat().st_mode), 0o600)
        self.assertEqual(connection.current().password, self.fake.password)
        self.save()
        self.assertEqual(connection.current().password, self.fake.password)
        Connection.objects.filter(pk=1).update(allowed_versions=[self.fake.version])
        connection.set_address(ACTOR, 'http://127.0.0.1:9')
        conf = connection.current()
        self.assertEqual((conf.password, conf.allowed), ('', ()))
        self.assertTrue(self.secret.exists())
        self.assertEqual(connection.status()['saved_for'], self.fake.url)
        self.save()
        self.assertEqual(connection.current().password, self.fake.password)
        self.assertNotIn(self.fake.password, self.audit_text())
        self.assertNotIn(self.fake.password, repr(connection.current()))
        self.assertNotIn('wrong-password-1', self.audit_text())

    def test_address_is_validated(self):
        for bad in ('', 'ftp://x', 'http://user:pw@127.0.0.1:1', 'http://10.0.0.5:8787', 'http://127.0.0.1:1/api',
                    'http://[::1'):
            with self.subTest(url=bad), self.assertRaises(ArtexError):
                connection.set_address(ACTOR, bad)
        self.assertFalse(Connection.objects.exists())

    def test_loose_password_file_is_refused(self):
        self.save(self.fake.password)
        self.secret.chmod(0o644)
        with self.assertRaisesMessage(ArtexError, 'mode 600'):
            connection.current()

    def test_setup_with_a_generated_password(self):
        self.fake.password = ''
        self.save()
        self.assertIs(connection.status()['initialised'], False)
        with self.assertRaisesMessage(ArtexError, 'Invalid setup token'):
            connection.initialise(ACTOR, 'wrong-token-1')
        self.assertFalse(self.secret.exists())
        connection.initialise(ACTOR, f' {SETUP_TOKEN} ')
        pw = connection.current().password
        self.assertGreaterEqual(len(pw), 32)
        self.assertEqual(self.fake.password, pw)
        st = connection.status()
        self.assertEqual((st['initialised'], st['version']), (True, self.fake.version))
        with self.assertRaisesMessage(ArtexError, 'already has a password'):
            connection.initialise(ACTOR, SETUP_TOKEN, 'another-password-1')
        self.assertEqual(connection.current().password, pw)
        text = self.audit_text()
        for secret in (pw, SETUP_TOKEN, 'wrong-token-1'):
            self.assertNotIn(secret, text)
        self.assertIn('"generated"', text)

    def test_setup_keeps_a_password_artex_took(self):
        self.fake.password = ''
        self.save()
        init = self.fake._init
        self.fake._init = lambda req: (init(req), (503, {'error': 'Data source unavailable'}))[1]
        connection.initialise(ACTOR, SETUP_TOKEN)
        self.assertTrue(self.fake.password)
        self.assertEqual(connection.current().password, self.fake.password)

    def test_setup_keeps_the_password_when_it_cannot_tell(self):
        self.fake.password = ''
        self.save()
        self.fake._init = lambda req: (503, {'error': 'Data source unavailable'})
        with mock.patch.object(connection, '_took', return_value='unknown'), \
                self.assertRaisesMessage(ArtexError, 'The board kept the password it sent'):
            connection.initialise(ACTOR, SETUP_TOKEN)
        self.assertEqual(len(connection.current().password), 43)

    def test_failed_setup_restores_the_password_before_it(self):
        self.fake.password = ''
        self.save()
        with connection._locked():
            connection._write_password(self.fake.url, 'an-older-password')
        with self.assertRaisesMessage(ArtexError, 'Invalid setup token'):
            connection.initialise(ACTOR, 'wrong-token-1')
        self.assertEqual(connection.current().password, 'an-older-password')

    def test_setup_with_a_chosen_password(self):
        self.fake.password = ''
        self.save()
        for bad in ('short', 'x' * 73, 'twelve chars\n'):
            with self.subTest(pw=bad), self.assertRaises(ArtexError):
                connection.initialise(ACTOR, SETUP_TOKEN, bad)
        connection.initialise(ACTOR, SETUP_TOKEN, 'a chosen password')
        self.assertEqual(self.fake.password, 'a chosen password')
        self.assertEqual(connection.current().password, 'a chosen password')

    def test_saved_password_signs_in_first(self):
        self.save()
        with self.assertRaises(APIError):
            connection.set_password(ACTOR, 'not-the-password')
        self.assertEqual(connection.current().password, '')
        connection.set_password(ACTOR, self.fake.password)
        self.assertEqual(connection.current().password, self.fake.password)

    def test_changes_need_a_saved_address(self):
        with self.assertRaisesMessage(ArtexError, 'save the ARTEX address here first'):
            connection.set_password(ACTOR, self.fake.password)
        with self.assertRaisesMessage(ArtexError, 'save the ARTEX address here first'):
            connection.allow_version(ACTOR)

    def test_allow_and_remove_the_running_version(self):
        self.save(self.fake.password)
        with self.assertRaisesMessage(ServiceError, 'no ARTEX version is allowed yet'):
            writer(ACTOR)
        self.assertEqual(connection.allow_version(ACTOR), self.fake.version)
        self.assertEqual(connection.current().allowed, (self.fake.version,))
        self.assertTrue(any(r.path == '/api/tasks/42/goals' for r in self.fake.requests()))
        writer(ACTOR)
        connection.remove_version(ACTOR, self.fake.version)
        with self.assertRaises(ServiceError):
            writer(ACTOR)
        with self.assertRaises(ArtexError):
            connection.remove_version(ACTOR, 'nope')

    def test_daemon_follows_a_changed_connection(self):
        (self.tmp / 'data').mkdir(exist_ok=True)
        out = io.StringIO()
        d = Daemon(actor='daemon', tick=1, sync_every=3600, grace=60, out=out)
        self.save(self.fake.password)
        connection.allow_version(ACTOR)
        d.once()
        self.assertIn('writes enabled', out.getvalue())
        connection.set_address(ACTOR, 'http://127.0.0.1:9')
        d.once()
        self.assertIn('writes paused: no ARTEX password is saved', out.getvalue())

    def test_version_that_breaks_the_spec_is_not_allowed(self):
        self.save(self.fake.password)
        self.fake.overrides['GET /api/llm/pool'] = lambda r: (500, {'error': 'boom'})
        with self.assertRaisesMessage(ArtexError, 'do not match the spec (llm-pool)'):
            connection.allow_version(ACTOR)
        self.assertEqual(connection.current().allowed, ())


class PageTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(User.objects.create_superuser('ops', password='x' * 16))

    def url(self, name):
        return reverse(f'admin:artex_connection_{name}')

    def test_setup_through_the_page(self):
        self.fake.password = ''
        html = self.client.get(self.url('changelist')).content.decode()
        self.assertIn('from the environment', html)
        r = self.client.post(self.url('address'), {'url': self.fake.url, 'password': ''})
        self.assertRedirects(r, self.url('changelist'))
        self.assertContains(self.client.get(self.url('changelist')), 'needs setting up')
        r = self.client.post(self.url('init'), {'setup_token': SETUP_TOKEN, 'password': ''}, follow=True)
        self.assertContains(r, 'ARTEX has its password')
        pw = self.fake.password
        self.assertNotIn(pw, r.content.decode())
        r = self.client.post(self.url('versions'), {'action': 'allow'}, follow=True)
        self.assertContains(r, f'Writes are allowed against ARTEX {self.fake.version}')
        actions = [json.loads(x)['action'] for x in self.audit_text().splitlines()]
        for a in ('artex.connection.address', 'artex.connection.init', 'artex.version.allow'):
            self.assertIn(a, actions)
        self.assertNotIn(pw, self.audit_text())

    def test_pages_work_with_an_unusable_password_file(self):
        connection.set_address(ACTOR, self.fake.url, self.fake.password)
        secret = self.tmp / 'artex-secret.json'
        secret.chmod(0o644)
        r = self.client.get(self.url('changelist'))
        self.assertContains(r, 'mode 600')
        self.assertContains(r, self.url('password'))
        self.assertEqual(self.client.get(self.url('address')).status_code, 200)
        r = self.client.post(self.url('password'), {'password': self.fake.password}, follow=True)
        self.assertContains(r, 'Saved the ARTEX password')
        self.assertEqual(oct(secret.stat().st_mode & 0o777), '0o600')
        self.assertEqual(self.client.post(self.url('versions'), {'action': 'drop'}).status_code, 400)

    def test_bad_password_shows_on_the_form(self):
        r = self.client.post(self.url('address'), {'url': self.fake.url, 'password': 'wrong-password-1'})
        self.assertContains(r, 'Incorrect username or password')
        self.assertNotContains(r, 'wrong-password-1')

    def test_permissions(self):
        u = User.objects.create_user('viewer', password='x' * 16, is_staff=True)
        u.user_permissions.add(Permission.objects.get(content_type__app_label='artex', codename='view_connection'))
        self.client.force_login(u)
        r = self.client.get(self.url('changelist'))
        self.assertEqual(r.status_code, 200)
        self.assertNotContains(r, self.url('address'))
        for name in ('address', 'init', 'password'):
            self.assertEqual(self.client.get(self.url(name)).status_code, 403)
        self.assertEqual(self.client.post(self.url('versions'), {'action': 'allow'}).status_code, 403)
        u.user_permissions.clear()
        self.assertEqual(self.client.get(self.url('changelist')).status_code, 403)
