# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import signal

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from scheduler.daemon import Daemon


class Command(BaseCommand):
    help = 'Fire schedules, finish interrupted submissions and sync active runs until stopped.'

    def add_arguments(self, parser):
        parser.add_argument('--tick', type=int, default=60, help='seconds between loops')
        parser.add_argument('--sync-every', type=int, default=120, help='minimum seconds between syncs of a run')
        parser.add_argument('--grace', type=int, default=900, help='seconds a slot may be late and still fire')
        parser.add_argument('--once', action='store_true', help='run one loop and exit')

    def handle(self, *args, **o):
        if not settings.ACTOR:
            raise CommandError('ARTEXBOARD_ACTOR is not set')
        try:
            d = Daemon(actor=settings.ACTOR, tick=o['tick'], sync_every=o['sync_every'], grace=o['grace'],
                       out=self.stdout)
        except Exception as exc:
            raise CommandError(str(exc)) from None
        if o['once']:
            d.once()
            return
        stopping = []
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stopping.append(1))
        d.run(stop=lambda: bool(stopping))
