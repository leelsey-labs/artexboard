# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import smtplib

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from scheduler.notify import daemon_stopped


class Command(BaseCommand):
    help = ('Email ARTEXBOARD_NOTIFY_EMAILS that the daemon has stopped. Its service runs this once it stops '
            'restarting the daemon (deploy/systemd).')

    def handle(self, *args, **options):
        if not settings.NOTIFY_EMAILS:
            raise CommandError('ARTEXBOARD_NOTIFY_EMAILS is empty, so nobody can be told')
        try:
            daemon_stopped()
        except (smtplib.SMTPException, OSError) as exc:
            raise CommandError(f'sending failed: {exc}') from None
        self.stdout.write('Sent.')
