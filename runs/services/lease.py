# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""A short per-run lease that serialises writes to one run's ARTEX task without holding a database lock across
network calls. Taking and renewing are single conditional UPDATEs; a crashed holder's lease expires on its own."""

import datetime as dt
import secrets
from contextlib import contextmanager

from django.db.models import Q
from django.utils import timezone

from ..models import Run
from .errors import ServiceError
from .session import find_run

# Longer than the slowest step between renewals: three ARTEX requests at the client's 120 s timeout.
LEASE_TTL = dt.timedelta(minutes=10)


class Busy(ServiceError):
    pass


class Lease:
    def __init__(self, pk, token):
        self.pk, self.token = pk, token

    def renew(self):
        """Extend the lease before the next ARTEX call; refuse to go on if another holder took it over."""
        n = Run.objects.filter(pk=self.pk, lease_owner=self.token).update(lease_until=timezone.now() + LEASE_TTL)
        if n != 1:
            raise Busy('the lease on this run expired and was taken over; nothing further was sent')


@contextmanager
def leased(ref):
    """Yield (run, lease) for a run no one else is writing to; raise Busy otherwise."""
    pk = find_run(ref).pk
    token, now = secrets.token_hex(16), timezone.now()
    taken = Run.objects.filter(pk=pk).filter(Q(lease_until__isnull=True) | Q(lease_until__lt=now)).update(
        lease_owner=token, lease_until=now + LEASE_TTL)
    if taken != 1:
        raise Busy('another submission or answer for this run is in progress; try again shortly')
    run = Run.objects.get(pk=pk)
    try:
        yield run, Lease(pk, token)
    finally:
        Run.objects.filter(pk=pk, lease_owner=token).update(lease_owner='', lease_until=None)
        # The caller keeps this instance; a later full save must not write the lease back.
        run.lease_owner, run.lease_until = '', None
