# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""HAR captures of a run's recorded traffic, kept as evidence. ARTEX caps the export and says so in its headers;
the board records what it was told and never parses the bodies."""

from django.utils import timezone

from audit.log import Log

from console.gate import raw
from core.text import line

from ..models import TrafficCapture
from .errors import ServiceError
from .evidence import evidence_path, save_evidence

MAX_HAR = 256 << 20


def _count(v):
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return 0


def capture(actor, run, client=None):
    if not run.task_id:
        raise ServiceError(f'run {run.key} has no ARTEX task yet')
    headers = {}

    def fetch(c):
        def write(out):
            headers.update(c.download(['traffic', 'export', 'har'], out, {'task_id': run.task_id},
                                      accept='application/json', limit=MAX_HAR)[1])
        sha, size = save_evidence(write, suffix='.har')
        reason = headers.get('x-artex-har-truncated-reason') or (
            'truncated' if headers.get('x-artex-har-truncated') == 'true' else '')
        return TrafficCapture.objects.create(
            run=run, sha256=sha, size=size, entries=_count(headers.get('x-artex-har-exported')),
            matched=_count(headers.get('x-artex-har-matched')), truncated=line(reason, 200), captured_by=actor,
            captured_at=timezone.now())

    return raw(actor, 'har.capture', run.key, {'task_id': run.task_id}, fetch, client)


def open_capture(actor, cap):
    """The stored HAR file, opened for reading, after recording who read it."""
    path = evidence_path(cap.sha256, '.har')

    def read():
        try:
            return path.open('rb')
        except OSError:
            raise ServiceError('the HAR file is missing') from None
    return Log(actor).do('raw.har.read', cap.run.key, {'sha256': cap.sha256}, read)
