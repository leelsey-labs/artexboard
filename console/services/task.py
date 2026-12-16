# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Per-task ARTEX features the run pages and the console both use: credentials for authenticated testing, and
coverage with its frontier and waivers."""

from artex.client import ArtexError
from core.text import has_control

from ..gate import ident, read, write

MASK = '__masked__'
MAX_FIELD = 500
MAX_PASSWORD = 4096


def _plain(value, what, limit=MAX_FIELD, required=False):
    value = (value or '').strip()
    if required and not value:
        raise ArtexError(f'{what} is required')
    if len(value) > limit or has_control(value):
        raise ArtexError(f'{what} must be at most {limit} characters, without control characters')
    return value


# Credentials. ARTEX keeps the password and returns only a mask; the board never stores, logs or audits one.

def credentials(task_id, client=None):
    rows = read(lambda c: c.call('GET', ['tasks', ident(task_id), 'credentials']), client)
    return rows if isinstance(rows, list) else []


def add_credential(actor, task_id, domain, username, password, note='', client=None):
    """Add or replace the login for (domain, username). An empty password asks the agent to make one up when it
    registers the account."""
    domain = _plain(domain, 'the domain', 253, required=True)
    username = _plain(username, 'the username', required=True)
    note = _plain(note, 'the note')
    if password == MASK or len(password or '') > MAX_PASSWORD or has_control(password or ''):
        raise ArtexError('the password cannot be used')
    body = {'domain': domain, 'username': username, 'password': password or '', 'note': note}
    detail = {'domain': domain, 'username': username, 'password': 'set' if password else 'agent makes one up'}
    return write(actor, 'task.credential.save', ident(task_id), detail,
                 lambda c: c.call('POST', ['tasks', ident(task_id), 'credentials'], body=body), client)


def delete_credential(actor, task_id, cid, client=None):
    return write(actor, 'task.credential.delete', ident(task_id), {'credential': ident(cid)},
                 lambda c: c.call('DELETE', ['tasks', ident(task_id), 'credentials', ident(cid)]), client)


# Coverage.

def coverage(task_id, client=None):
    return read(lambda c: c.call('GET', ['tasks', ident(task_id), 'coverage']), client)


def frontier(task_id, limit=200, client=None):
    return read(lambda c: c.call('GET', ['tasks', ident(task_id), 'coverage', 'frontier'], {'limit': limit}), client)


CELL_KEYS = ('surface', 'risk_area', 'vector', 'actor')


def cell(raw):
    """A frontier cell's key from what the page sent back."""
    if not isinstance(raw, dict) or not raw.get('surface') or not raw.get('risk_area'):
        raise ArtexError('a coverage cell needs its surface and risk area')
    return {k: _plain(str(raw.get(k) or ''), k, 2000) for k in CELL_KEYS if raw.get(k)}


def waive(actor, task_id, cells, reason, client=None):
    """Mark coverage cells as deliberately not tested, with the reason, so the task can complete without them."""
    reason = _plain(reason, 'a reason', required=True)
    cells = [cell(c) for c in cells]
    if not cells:
        raise ArtexError('choose at least one cell')
    detail = {'cells': len(cells), 'reason': reason,
              'first': ' / '.join(cells[0].get(k, '') for k in ('surface', 'risk_area'))}
    return write(actor, 'task.coverage.waive', ident(task_id), detail,
                 lambda c: c.call('POST', ['tasks', ident(task_id), 'coverage', 'waive'],
                                  body={'cells': cells, 'reason': reason}), client,
                 outcome=lambda r: {'waived': r.get('waived')})


def summary(cov):
    """What the board keeps of a coverage report: enough for the run page and the report gate."""
    if not isinstance(cov, dict) or not cov.get('enabled'):
        return {'enabled': False}
    comp = cov.get('completeness') if isinstance(cov.get('completeness'), dict) else {}

    def count(v):
        return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0
    pct = cov.get('pct')
    return {'enabled': True, 'tested': count(cov.get('tested')), 'denominator': count(cov.get('denominator')),
            'pct': round(pct, 1) if isinstance(pct, (int, float)) and not isinstance(pct, bool) else None,
            'complete': comp.get('complete') is True, 'state': str(comp.get('state') or '')[:40],
            'caveat': str(comp.get('caveat') or '')[:300], 'gaps': len(cov.get('gaps') or []),
            'unexamined': len(cov.get('unexamined') or [])}
