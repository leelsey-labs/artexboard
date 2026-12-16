# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Signed authorisations, kept content-addressed under DATA_DIR/authorisations/<sha256> with mode 0600."""

import hashlib
import os
import re
import tempfile
from pathlib import Path

from django.conf import settings

MAX_SIZE = 32 << 20
_SHA = re.compile(r'^[0-9a-f]{64}$')


def folder():
    d = Path(settings.DATA_DIR) / 'authorisations'
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def path(sha):
    if not _SHA.match(sha or ''):
        raise ValueError('invalid authorisation hash')
    return folder() / sha


def save(upload):
    """Store an uploaded file; returns its SHA-256."""
    if upload.size > MAX_SIZE:
        raise ValueError(f'the authorisation file exceeds {MAX_SIZE >> 20} MiB')
    d = folder()
    h = hashlib.sha256()
    fd, tmp = tempfile.mkstemp(prefix='.incoming-', dir=d)
    try:
        with os.fdopen(fd, 'wb') as f:
            for chunk in upload.chunks():
                h.update(chunk)
                f.write(chunk)
            f.flush()
            os.fsync(f.fileno())
        final = d / h.hexdigest()
        if not final.exists():
            os.rename(tmp, final)
        return h.hexdigest()
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read(sha):
    """The file's bytes, or ValueError when it is missing or no longer matches its hash."""
    try:
        data = path(sha).read_bytes()
    except OSError:
        raise ValueError('the authorisation file is missing') from None
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError('the authorisation file does not match its recorded hash')
    return data
