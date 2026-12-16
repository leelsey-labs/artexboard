# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.core.management.base import BaseCommand, CommandError

from core.text import line
from runs.services import sync_runs

from ._common import FAILURES, fail


class Command(BaseCommand):
    help = 'Collect state, findings, evidence and questions from ARTEX (read-only).'

    def add_arguments(self, parser):
        parser.add_argument('runs', nargs='*', help='run keys or task ids; default every active run')
        parser.add_argument('--refresh', action='store_true', help='fetch every finding again')

    def handle(self, *args, **o):
        try:
            out = sync_runs(o['runs'] or None, refresh=o['refresh'])
        except FAILURES as exc:
            fail(exc)
        failed = False
        for r, res, errors in out:
            if res:
                self.stdout.write(f'{r.key} {r.state}: {res.new_findings} new, {res.changed_findings} changed, '
                                  f'{res.evidence_fetched} evidence, {res.new_questions} question(s)')
            for e in errors:
                failed = True
                self.stderr.write(line(e, 512))
        if failed:
            raise CommandError('some runs did not sync cleanly')
