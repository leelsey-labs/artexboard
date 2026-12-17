# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""How the console reaches ARTEX. Reads go straight through. Writes pass the version gate and are recorded in the
audit log before they are sent. Reading raw contents (traffic, LLM records, workspace files, stored secrets) is
audited too. A write that weakens an approval guardrail also carries the reason given for it."""

import re

from artex.client import ArtexError, InvalidID, valid_id
from audit.log import Log
from runs.services.session import connect, writer

MAX_REASON = 500


def ident(value):
    """value as an ARTEX id, or InvalidID."""
    value = str(value)
    if not valid_id(value):
        raise InvalidID()
    return value


def read(fn, client=None):
    return fn(connect(client))


def write(actor, action, target, detail, fn, client=None, outcome=None):
    w = writer(actor, client)
    return w.log.do(action, target, detail, lambda: fn(w.client), outcome)


def raw(actor, action, target, detail, fn, client=None):
    """A read of raw contents, recorded as an attempt and its outcome. It needs no version gate: it changes
    nothing in ARTEX."""
    c = connect(client)
    return Log(actor).do(f'raw.{action}', target, detail, lambda: fn(c))


def weaken(actor, action, target, reason, detail, fn, client=None):
    reason = (reason or '').strip()
    if not reason or len(reason) > MAX_REASON:
        raise ArtexError(f'a reason of 1-{MAX_REASON} characters is required')
    return write(actor, f'guardrail.{action}', target, {**(detail or {}), 'reason': reason}, fn, client)


_FIELD = re.compile(r'^[a-z][a-z0-9_]*\Z')


def fields(obj, what):
    """ARTEX matches JSON keys to its fields ignoring case, so a second spelling of a key could carry the value it
    uses while the board judges another. Only ARTEX's own lower-case names are taken."""
    bad = next((k for k in obj if not _FIELD.match(k)), None)
    if bad is not None:
        raise ArtexError(f'{what} has the key {bad[:40]!r}; use ARTEX\'s lower-case field names')
