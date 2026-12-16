# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import datetime as dt
import shutil
import tempfile
from pathlib import Path

from django.test import TestCase, override_settings
from django.utils import timezone

from artex.fake import FakeArtex
from engagements.models import Engagement
from runs.models import CheckProfile, Run
from runs.services import start_run

ACTOR = 'tester'
KEY = 'abcdef0123456789'


def open_engagement(slug, **fields):
    """An engagement open now for a year, over example.test, with an authorisation on file."""
    now = timezone.now()
    defaults = {'name': slug, 'client': 'ACME', 'starts_at': now - dt.timedelta(days=1),
                'ends_at': now + dt.timedelta(days=365), 'scope': [{'kind': 'domain', 'value': 'example.test'}],
                'authorisation_sha256': '0' * 64, **fields}
    return Engagement.objects.update_or_create(slug=slug, defaults=defaults)[0]


class FakeArtexTestCase(TestCase):
    """A fake ARTEX, a private data directory and audit log, and the example profile."""

    fixtures = ['web-api-baseline.json']
    versions = None

    def setUp(self):
        self.fake = FakeArtex().start()
        self.addCleanup(self.fake.stop)
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        self.tmp = tmp
        self.audit_path = tmp / 'audit.jsonl'
        self.configure(self.versions)
        self.profile = CheckProfile.objects.get(slug='web-api-baseline')
        for slug in ('acme-2026', 'acme', 'other-2026'):
            open_engagement(slug)

    def configure(self, versions=None, **extra):
        values = {**self.fake.settings(versions), 'AUDIT_LOG': self.audit_path, 'DATA_DIR': self.tmp / 'data',
                  'ARTEX_SECRET_FILE': self.tmp / 'artex-secret.json',
                  'EVIDENCE_VERIFIER': '', **extra}
        cm = override_settings(**values)
        cm.enable()
        self.addCleanup(cm.disable)

    def start(self, **kwargs):
        return start_run(ACTOR, self.profile, 'https://app.example.test', root_domain='example.test',
                         engagement='acme-2026', **kwargs)

    def only_run(self):
        runs = list(Run.objects.all())
        self.assertEqual(len(runs), 1)
        return runs[0]

    def audit_text(self):
        return self.audit_path.read_text() if self.audit_path.exists() else ''

    def posts(self, path):
        return sum(1 for r in self.fake.requests() if (r.method, r.path) == ('POST', path))

    def active_run(self, key=KEY):
        return Run.objects.create(
            key=key, profile=self.profile, base_url='https://app.example.test', engagement='acme',
            request={'name': 'board:test'}, started_by=ACTOR, state=Run.State.ACTIVE, task_id='42')
