# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.core.management.base import BaseCommand, CommandError

from audit.log import AuditError, verify


class Command(BaseCommand):
    help = "Check the audit log's sequence and hash chain."

    def handle(self, *args, **options):
        try:
            s = verify()
        except AuditError as exc:
            raise CommandError(str(exc)) from exc
        self.stdout.write(f'audit log intact: {s.entries} entries, head {s.head or "-"}')
