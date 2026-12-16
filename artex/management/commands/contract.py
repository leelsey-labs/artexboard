# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.core.management.base import BaseCommand, CommandError

from artex import client as artex
from artex.contract import check
from core.text import line


class Command(BaseCommand):
    help = "Check live ARTEX responses against the board's copy of the control spec."

    def add_arguments(self, parser):
        parser.add_argument('--task', default='', help='also probe this task id and its first finding')
        parser.add_argument('--json', action='store_true', help='print the checks as JSON')

    def handle(self, *args, **options):
        try:
            checks = check(artex.Client.from_settings(), options['task'])
        except artex.ArtexError as exc:
            raise CommandError(str(exc)) from exc
        if options['json']:
            self.stdout.write(json.dumps([c.as_dict() for c in checks], indent=2))
        else:
            for c in checks:
                if c.error:
                    self.stdout.write(f'FAIL {c.name:<9} {line(c.error, 300)}')
                elif c.problems:
                    self.stdout.write(f'FAIL {c.name:<9} {len(c.problems)} problem(s)')
                    for p in c.problems:
                        self.stdout.write(f'     {line(p, 300)}')
                else:
                    self.stdout.write(f'ok   {c.name}')
        failed = sum(not c.ok for c in checks)
        if failed:
            raise CommandError(f'{failed} of {len(checks)} endpoint(s) do not match the spec; do not allow this '
                               'ARTEX version for writes until they are reviewed')
