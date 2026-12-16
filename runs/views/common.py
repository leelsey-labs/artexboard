# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.contrib import messages

from artex.client import ArtexError
from audit.log import AuditError, OutcomeNotLogged
from core.access import need as need_any
from core.text import clean, line

from .. import services

FAILURES = (ArtexError, AuditError, services.ServiceError, ValueError, OSError)
MAX_SHOWN = 4000
SEVERITY_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}


def actor(request):
    return request.user.get_username()


def need(request, perm):
    need_any(request, f'runs.{perm}')


def fail(request, exc, prefix=''):
    # The action took effect; only its audit outcome is missing, so the operator must not repeat it.
    level = messages.WARNING if isinstance(exc, OutcomeNotLogged) else messages.ERROR
    messages.add_message(request, level, line(f'{prefix}{exc}', 512))


def pretty(value):
    """Indented JSON for display; the template escapes it."""
    return clean(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)) if value not in (None, '', {}, []) else ''


def pos_int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0


__all__ = ['FAILURES', 'MAX_SHOWN', 'OutcomeNotLogged', 'SEVERITY_RANK', 'actor', 'fail', 'need', 'pos_int', 'pretty']
