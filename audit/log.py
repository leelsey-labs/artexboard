# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Append-only record of control actions. ARTEX records every API decision as its single account, so this log is
the source of truth for who did what.

It is a JSON-lines file outside the database: each line carries a sequence number and the SHA-256 of the previous
line, so removing or editing an entry breaks the chain. Writers in different processes serialise on a lock."""

import errno
import fcntl
import hashlib
import json
import os
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from django.conf import settings

MAX_ENTRY_BYTES = 64 * 1024


class AuditError(Exception):
    pass


class TornLine(AuditError):
    """The log ends without a newline, as after a crash during a write. Inspect it before anything is appended."""


class OutcomeNotLogged(AuditError):
    """The action ran and succeeded, but its outcome entry could not be written. Do not treat it as failed."""


@contextmanager
def _locked(path, exclusive):
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    except OSError as exc:
        raise AuditError(f'audit: cannot open {path.name}: {exc.strerror}') from exc
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield fd
    finally:
        os.close(fd)


def _last_line(fd):
    size = os.fstat(fd).st_size
    if size == 0:
        return None
    n = min(size, MAX_ENTRY_BYTES + 1)
    buf = os.pread(fd, n, size - n)
    if not buf.endswith(b'\n'):
        raise TornLine('audit: log ends with a partial line')
    body = buf[:-1]
    i = body.rfind(b'\n')
    if i < 0 and n < size:
        raise AuditError(f'audit: last entry exceeds {MAX_ENTRY_BYTES} bytes')
    return body[i + 1:]


def _hash(line_bytes):
    return hashlib.sha256(line_bytes).hexdigest()


class Log:
    def __init__(self, actor, path=None, now=None):
        if not actor:
            raise AuditError('audit: an actor is required')
        self.path = Path(path or settings.AUDIT_LOG)
        self.actor = actor
        self.now = now or (lambda: datetime.now(UTC))
        with _locked(self.path, False) as fd:
            _last_line(fd)

    def do(self, action, target, detail, fn, outcome=None):
        """Record an attempt, run fn, then record the outcome. fn does not run if the attempt cannot be recorded:
        an unaudited control action is refused. outcome(result), if given, is the detail of the outcome entry."""
        self.write(action, target, 'attempt', detail=detail)
        try:
            result = fn()
        except Exception as exc:
            try:
                self.write(action, target, 'error', error=str(exc))
            except AuditError as log_exc:
                raise exc from log_exc
            raise
        try:
            self.write(action, target, 'ok', detail=outcome(result) if outcome else None)
        except AuditError as exc:
            raise OutcomeNotLogged(f'{action} was carried out, but recording its outcome failed ({exc}); do not '
                                   'repeat it') from exc
        return result

    def write(self, action, target, phase, detail=None, error=''):
        with _locked(self.path, True) as fd:
            last = _last_line(fd)
            if last is None:
                seq, prev = 1, ''
            else:
                try:
                    seq, prev = json.loads(last)['seq'] + 1, _hash(last)
                except (ValueError, KeyError, TypeError) as exc:
                    raise AuditError('audit: last entry is not valid JSON') from exc
            entry = {
                'seq': seq, 'prev': prev, 'time': self.now().astimezone(UTC).isoformat().replace('+00:00', 'Z'),
                'actor': self.actor, 'action': action, 'phase': phase,
            }
            if target:
                entry['target'] = str(target)
            if detail:
                entry['detail'] = {str(k): str(v) for k, v in detail.items() if v not in (None, '')}
            if error:
                entry['error'] = error
            data = json.dumps(entry, ensure_ascii=False, separators=(',', ':')).encode()
            if len(data) >= MAX_ENTRY_BYTES:
                raise AuditError(f'audit: entry for {action} exceeds {MAX_ENTRY_BYTES} bytes')
            data += b'\n'
            size = os.fstat(fd).st_size
            try:
                written = os.write(fd, data)
                if written != len(data):
                    raise OSError(errno.ENOSPC, f'short write ({written} of {len(data)} bytes)')
                os.fsync(fd)
            except OSError as exc:
                # A part-written line must not stand as a recorded attempt, nor block every later write.
                try:
                    os.ftruncate(fd, size)
                except OSError:
                    pass
                raise AuditError(f'audit: write failed: {exc.strerror}') from exc


@dataclass
class Summary:
    entries: int = 0
    head: str = ''  # SHA-256 of the last line; record it elsewhere to anchor the chain


def verify(path=None):
    """Walk the whole log and check the sequence and hash chain."""
    path = Path(path or settings.AUDIT_LOG)
    if not path.exists():
        raise AuditError(f'audit: {path} does not exist')
    summary, prev = Summary(), ''
    with _locked(path, False) as fd, os.fdopen(os.dup(fd), 'rb') as f:
        f.seek(0)
        for number, raw in enumerate(f, start=1):
            if not raw.endswith(b'\n'):
                raise TornLine(f'audit: line {number} is a partial line')
            data = raw[:-1]
            try:
                entry = json.loads(data)
            except ValueError:
                raise AuditError(f'audit: line {number} is not valid JSON') from None
            if entry.get('seq') != number:
                raise AuditError(f'audit: line {number} has seq {entry.get("seq")}; entries were removed or reordered')
            if entry.get('prev') != prev:
                raise AuditError(f'audit: line {number} does not chain to the line before; the log was edited')
            prev = _hash(data)
            summary.entries, summary.head = number, prev
    return summary


TAIL_CHUNK = 64 * 1024


def read_tail(limit=200, path=None):
    """The newest entries, newest first, for display. Reads back from the end only as far as it needs."""
    path = Path(path or settings.AUDIT_LOG)
    if not path.exists() or limit <= 0:
        return []
    with _locked(path, False) as fd:
        pos = os.fstat(fd).st_size
        buf = b''
        while pos > 0 and buf.count(b'\n') <= limit:
            n = min(TAIL_CHUNK, pos)
            pos -= n
            buf = os.pread(fd, n, pos) + buf
    lines = buf.splitlines()
    if pos > 0:
        lines = lines[1:]  # the first line may start before what was read
    lines = lines[-limit:]
    out = []
    for raw in reversed(lines):
        try:
            out.append(json.loads(raw))
        except ValueError:
            continue
    return out
