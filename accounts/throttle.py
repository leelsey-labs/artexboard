# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Lockout after repeated failures, counted three ways within a window: one account from one address, one address
across accounts, and one account across addresses (a distributed guess). Each limit is a bound on guessing, not on
use: a correct answer clears only its own account-and-address count. An IPv6 address counts as its /64, the block one
host is usually given."""

import datetime as dt
import ipaddress

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .models import LoginFailure

Kind = LoginFailure.Kind
SPREAD = 4  # an address, or an account across addresses, gets this many times the per-pair limit


def client_ip(request):
    """The peer address; behind a proxy, the address the proxy appended last (anything before it is the
    client's own claim). A port the proxy added is dropped. None when it cannot be read: every such client then
    shares one lockout count."""
    raw = request.META.get('REMOTE_ADDR', '')
    if settings.BEHIND_PROXY:
        forwarded = request.META.get('HTTP_X_FORWARDED_FOR', '')
        if forwarded:
            raw = forwarded.split(',')[-1].strip()
    for candidate in (raw, raw.rsplit(':', 1)[0].strip('[]')):
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass
    return None


def _block(ip):
    if ip is not None and ipaddress.ip_address(ip).version == 6:
        return str(ipaddress.ip_network(f'{ip}/64', strict=False).network_address)
    return ip


def _at(ip):
    return {'ip__isnull': True} if ip is None else {'ip': _block(ip)}


def _window():
    return dt.timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)


def _key(username):
    return (username or '').strip().casefold()[:254]


def retry_after(kind, username, ip, now=None):
    """Seconds until another attempt is allowed; 0 when one is allowed now."""
    now = now or timezone.now()
    limit = settings.LOGIN_MAX_FAILURES
    recent = LoginFailure.objects.filter(kind=kind, at__gte=now - _window())
    user = _key(username)
    rules = [(recent.filter(**_at(ip)), limit * SPREAD)]
    if user:
        rules.append((recent.filter(username=user, **_at(ip)), limit))
        rules.append((recent.filter(username=user), limit * SPREAD))
    wait = 0
    for qs, n in rules:
        times = list(qs.order_by('-at').values_list('at', flat=True)[:n])
        if len(times) >= n:
            wait = max(wait, int((times[-1] + _window() - now).total_seconds()) + 1)
    return wait


def record(kind, username, ip):
    now = timezone.now()
    LoginFailure.objects.filter(at__lt=now - _window()).delete()
    LoginFailure.objects.create(kind=kind, username=_key(username), ip=_block(ip), at=now)


def claim(kind, username, ip):
    """Check the lockout and count this attempt as a failure in one write transaction, so attempts sent at once
    cannot all pass the check. Returns the seconds to wait (nothing counted), or 0: then clear on a correct answer,
    or unclaim when the answer was never checked."""
    with transaction.atomic():
        wait = retry_after(kind, username, ip)
        if not wait:
            record(kind, username, ip)
    return wait


def unclaim(kind, username, ip):
    row = LoginFailure.objects.filter(kind=kind, username=_key(username), **_at(ip)).order_by('-at', '-pk').first()
    if row is not None:
        row.delete()


def clear(kind, username, ip):
    LoginFailure.objects.filter(kind=kind, username=_key(username), **_at(ip)).delete()


def locked_message(seconds, what='failed attempts'):
    minutes = max(1, -(-seconds // 60))
    return (f'Too many {what}. Try again in {minutes} minute{"s" if minutes != 1 else ""}, or ask an '
            'administrator to clear the lockout.')
