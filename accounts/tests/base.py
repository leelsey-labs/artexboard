# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json
import shutil
import tempfile
import time
from pathlib import Path

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts import totp
from accounts.models import TOTPDevice

PASSWORD = 'correct horse battery staple 2026'


class AccountTestCase(TestCase):
    """A private audit log, two-step verification required, and one staff user."""

    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        self.audit_path = tmp / 'audit.jsonl'
        self.settings_override(AUDIT_LOG=self.audit_path, REQUIRE_2FA=True, LOGIN_MAX_FAILURES=5,
                               LOGIN_LOCKOUT_MINUTES=15, PASSWORD_LOGIN=True)
        self.user = get_user_model().objects.create_user('operator', 'op@example.test', PASSWORD, is_staff=True)

    def settings_override(self, **values):
        cm = override_settings(**values)
        cm.enable()
        self.addCleanup(cm.disable)

    def audit(self, action=None):
        if not self.audit_path.exists():
            return []
        entries = [json.loads(line) for line in self.audit_path.read_text().splitlines()]
        return [e for e in entries if action is None or e['action'] == action]

    def enrol(self, user=None):
        secret = totp.new_secret()
        TOTPDevice.objects.create(user=user or self.user, secret=secret)
        return secret

    @staticmethod
    def code(secret, offset=0):
        return totp.code_at(secret, int(time.time() // totp.STEP) + offset)

    def password_step(self, username='operator', password=PASSWORD, next_url=None, **meta):
        data = {'username': username, 'password': password}
        if next_url:
            data['next'] = next_url
        return self.client.post(reverse('accounts:login'), data, **meta)

    def signed_in(self):
        return '_auth_user_id' in self.client.session
