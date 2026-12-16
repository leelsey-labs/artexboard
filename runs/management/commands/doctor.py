# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand

from artex.client import Client, check_version
from artex.connection import current
from audit.log import verify
from core.text import line
from scheduler.models import Schedule

from ...models import Run
from ._common import FAILURES, fail


class Command(BaseCommand):
    help = 'Check the ARTEX connection, its version against the allow-list and the audit chain.'

    def handle(self, *args, **o):
        try:
            conf = current()
            self.stdout.write(f'connection: {conf.source} ({line(conf.url, 200) or "no address"})')
            h = Client.from_settings().health()
        except FAILURES as exc:
            fail(exc)
        version = h.get('version') or ''
        self.stdout.write(f'artex: reachable, version {line(version, 64) or "unknown"}')
        try:
            check_version(h, list(conf.allowed))
            self.stdout.write('version gate: pass')
        except FAILURES as exc:
            self.stdout.write(f'version gate: FAIL ({exc})')
        if not Path(settings.AUDIT_LOG).exists() and not Run.objects.exists() and not Schedule.objects.exists():
            # A fresh install: the log is created by the first audited action. Once runs or schedules exist, a
            # missing log means it was removed, and verify() below reports that.
            self.stdout.write('audit log: not started yet (no runs or schedules)')
            return
        try:
            s = verify()
            self.stdout.write(f'audit log: {s.entries} entries, chain intact')
        except FAILURES as exc:
            fail(exc)
