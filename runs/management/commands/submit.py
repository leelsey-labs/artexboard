# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.core.management.base import BaseCommand

from runs.services import submit

from ._common import FAILURES, actor, fail


class Command(BaseCommand):
    help = 'Finish an interrupted submission; never creates a second task.'

    def add_arguments(self, parser):
        parser.add_argument('run', help='run key or task id')
        parser.add_argument('--actor')

    def handle(self, *args, **o):
        try:
            r = submit(actor(o), o['run'])
        except FAILURES as exc:
            fail(exc)
        self.stdout.write(f'run {r.key} task {r.task_id or "-"} {r.state}')
