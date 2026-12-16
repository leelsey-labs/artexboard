# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.core.management.base import BaseCommand

from runs.services import start_run

from ._common import FAILURES, actor, fail


class Command(BaseCommand):
    help = 'Render a check profile for a target and submit it to ARTEX.'

    def add_arguments(self, parser):
        parser.add_argument('profile', help='profile slug (newest version)')
        parser.add_argument('--url', required=True)
        parser.add_argument('--engagement', required=True)
        parser.add_argument('--host', action='append', default=[], dest='hosts')
        parser.add_argument('--root-domain', default='')
        parser.add_argument('--actor')

    def handle(self, *args, **o):
        try:
            r = start_run(actor(o), o['profile'], o['url'], o['hosts'], o['root_domain'], o['engagement'])
        except FAILURES as exc:
            fail(exc)
        self.stdout.write(f'run {r.key} task {r.task_id or "-"} {r.state}')
