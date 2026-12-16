# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Evidence packages: md-zip exports kept content-addressed under DATA_DIR/evidence/<sha256>.zip and checked
offline with artex-evidence-verify."""

import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings

from core.text import line

from ..models import EvidencePackage
from .errors import ServiceError, VerifierError

VERIFY_TIMEOUT = 120
MAX_VERIFIER_OUTPUT = 1 << 20
_SHA = re.compile(r'^[0-9a-f]{64}$')

PASS = EvidencePackage.Verify.PASS.value
NO_BOUND_TRAFFIC = EvidencePackage.Verify.NO_BOUND_TRAFFIC.value
FAIL = EvidencePackage.Verify.FAIL.value
NOT_RUN = EvidencePackage.Verify.NOT_RUN.value


def evidence_dir():
    d = Path(settings.DATA_DIR) / 'evidence'
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def evidence_path(sha256, suffix='.zip'):
    if not isinstance(sha256, str) or not _SHA.match(sha256):
        raise ServiceError(f'invalid evidence hash {sha256!r}')
    return evidence_dir() / f'{sha256}{suffix}'


class _HashingFile:
    def __init__(self, f):
        self.f, self.h, self.n = f, hashlib.sha256(), 0

    def write(self, b):
        self.f.write(b)
        self.h.update(b)
        self.n += len(b)
        return len(b)


def save_evidence(write, suffix='.zip'):
    """Store what write(out) produces under its SHA-256, atomically and with mode 0600. Returns (sha256, size)."""
    d = evidence_dir()
    fd, tmp = tempfile.mkstemp(prefix='.incoming-', dir=d)
    try:
        with os.fdopen(fd, 'wb') as f:
            out = _HashingFile(f)
            write(out)
            f.flush()
            os.fsync(f.fileno())
        sha = out.h.hexdigest()
        final = d / f'{sha}{suffix}'
        if not final.exists():
            os.rename(tmp, final)
            _sync_dir(d)
        return sha, out.n
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _sync_dir(d):
    fd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass
class Package:
    sha256: str
    size: int
    evidence_version: int
    fetched_at: object
    verify: str = NOT_RUN
    verify_note: str = ''


def fetch_evidence(client, row, now, verifier=''):
    """Download a finding's export and, when a verifier is configured, check it offline. Returns (package, error):
    a verifier that cannot run leaves the package recorded as not verified, with the error, so it is not
    downloaded again on every sync. Raises when the download itself fails."""
    fid = row['finding_id']
    sha, size = save_evidence(lambda out: client.export_evidence(fid, out))
    pkg = Package(sha, size, int(row.get('evidence_version') or 0), now)
    if not verifier:
        return pkg, None
    try:
        pkg.verify, pkg.verify_note = verify(verifier, evidence_path(sha), sha)
    except VerifierError as exc:
        pkg.verify_note = 'verifier could not run'
        return pkg, exc
    return pkg, None


def verify(verifier, path, sha256):
    """Run artex-evidence-verify on an archive, without a shell and with a timeout. Returns (outcome, note).
    VerifierError means the verifier itself could not run, not that the archive failed."""
    if not verifier or not os.path.isabs(verifier):
        raise VerifierError('evidence verifier path must be absolute')
    with tempfile.TemporaryFile() as out:
        try:
            proc = subprocess.run([verifier, '-json', '-sha256', sha256, str(path)], stdin=subprocess.DEVNULL,
                                  stdout=out, stderr=subprocess.DEVNULL, timeout=VERIFY_TIMEOUT, shell=False,
                                  check=False)
        except subprocess.TimeoutExpired:
            raise VerifierError(f'evidence verifier: timed out after {VERIFY_TIMEOUT} s') from None
        except OSError as exc:
            raise VerifierError(f'evidence verifier: {exc.strerror or exc}') from None
        out.seek(0)
        data = out.read(MAX_VERIFIER_OUTPUT)
    try:
        res = json.loads(data)
        if not isinstance(res, dict):
            raise ValueError
    except ValueError:
        res = None
    outcome = (res or {}).get('outcome') or ''
    if proc.returncode == 0 and res is not None and outcome in (PASS, NO_BOUND_TRAFFIC):
        return outcome, ''
    if proc.returncode == 1 and res is not None:
        return FAIL, _failure_note(outcome, res.get('refusal') or '', len(res.get('failures') or []))
    if proc.returncode != 0:
        raise VerifierError(f'evidence verifier: exit status {proc.returncode}')
    raise VerifierError(f'evidence verifier: unexpected output (outcome {outcome!r})')


def _failure_note(outcome, refusal, failures):
    parts = []
    if outcome:
        parts.append(str(outcome))
    if refusal:
        parts.append(f'refused: {line(str(refusal), 300)}')
    if failures:
        parts.append(f'{failures} failed check(s)')
    return '; '.join(parts)
