# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Sign-in events in the hash-chained audit log. A sign-in or account change that cannot be recorded does not
happen (Log.do); a refusal is recorded when possible but never changes the reply."""

import logging

from audit.log import AuditError, Log
from core.text import line

ANONYMOUS = 'anonymous'
logger = logging.getLogger(__name__)


def name(value):
    return line(str(value or ''), 150)


def done(actor, action, target, detail, fn):
    return Log(name(actor)).do(action, name(target), detail, fn)


def note(actor, action, target, detail, phase='ok'):
    """Record an event whose reply does not depend on the record, such as a refusal."""
    try:
        Log(name(actor) or ANONYMOUS).write(action, name(target), phase, detail=detail)
    except AuditError as exc:
        logger.error('%s for %s was not recorded: %s', action, name(target), exc)


def refused(actor, action, target, detail):
    note(actor, action, target, detail, 'denied')


def unavailable(exc):
    return f'Sign-in is unavailable because the audit log cannot be written ({line(str(exc), 200)}).'


def unrecorded(exc):
    return f'This took effect, but the audit log could not record it ({line(str(exc), 200)}). Tell an administrator.'
