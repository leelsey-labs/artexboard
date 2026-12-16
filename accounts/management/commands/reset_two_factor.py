# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from accounts.flow import reset_second_factor
from audit.log import AuditError


class Command(BaseCommand):
    help = ('Remove a user\'s authenticator and recovery codes, for a lost phone when no administrator can sign '
            'in. With two-step verification required, the user sets up a new one at the next sign-in.')

    def add_arguments(self, parser):
        parser.add_argument('username')

    def handle(self, *args, **options):
        user = get_user_model().objects.filter(username=options['username']).first()
        if user is None:
            raise CommandError('no such user')
        if not settings.ACTOR:
            raise CommandError('set ARTEXBOARD_ACTOR (or USER) to say who is acting')
        try:
            reset_second_factor(settings.ACTOR, user)
        except AuditError as exc:
            raise CommandError(str(exc)) from exc
        self.stdout.write(f'two-step verification reset for {user.get_username()}')
