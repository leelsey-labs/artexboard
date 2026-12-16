# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.conf import settings
from django.core.management.base import CommandError

from artex.client import ArtexError
from audit.log import AuditError
from runs.services import ServiceError

FAILURES = (ArtexError, AuditError, ServiceError, ValueError, OSError)


def actor(options):
    who = options.get('actor') or settings.ACTOR
    if not who:
        raise CommandError('no actor: pass --actor or set ARTEXBOARD_ACTOR')
    return who


def fail(exc):
    raise CommandError(str(exc)) from None
