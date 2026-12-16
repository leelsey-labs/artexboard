# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.contrib.auth.models import Permission, User
from django.urls import reverse

from runs.tests.base import FakeArtexTestCase

PASSWORD = 'correct horse battery'


class ConsoleTestCase(FakeArtexTestCase):
    """A superuser signed in, a fake ARTEX, and helpers to stub ARTEX routes and read the audit log."""

    def setUp(self):
        super().setUp()
        self.admin = User.objects.create_superuser('ops', password=PASSWORD)
        self.client.force_login(self.admin)

    def url(self, name, *args, **kwargs):
        return reverse(f'console:{name}', args=args, kwargs=kwargs or None)

    def stub(self, route, body, status=200):
        """Answer 'METHOD /api/path' with body; returns the list the requests' JSON bodies are appended to."""
        seen = []

        def handler(req):
            seen.append(req.json() if req.body else req.params())
            return (status, body(req) if callable(body) else body)
        self.fake.overrides[route] = handler
        return seen

    def entries(self, action):
        return [e for e in map(json.loads, self.audit_text().splitlines()) if e['action'] == action]

    def user(self, *codenames):
        u = User.objects.create_user(f'user{User.objects.count()}', password=PASSWORD, is_staff=True)
        u.user_permissions.add(*Permission.objects.filter(content_type__app_label='console', codename__in=codenames))
        self.client.force_login(u)
        return u
