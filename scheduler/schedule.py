# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Check profiles on a timetable. Each slot maps to a fixed run key, so firing a slot twice (after a crash or from
two daemons) finds the existing run instead of starting another."""

import datetime as dt
import hashlib
import re
import zoneinfo

from runs import profiles
from runs.models import SLUG

from .cron import parse_cron

MAX_SLOT_WALK = 200_000
VALIDATION_KEY = 'validate0'
SCHEDULE_KEY_TAG = 'artexboard schedule'
RESTART_AFTER = dt.timedelta(days=30)

_SLUG = re.compile(SLUG)


def location(s):
    """The schedule's time zone; an empty name means UTC. Raises ValueError."""
    tz = s.timezone or 'UTC'
    try:
        return zoneinfo.ZoneInfo(tz)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        raise ValueError(f'timezone {tz!r}: unknown time zone') from None


def validate_schedule(s):
    """Validate a Schedule and render its profile once with a validation key, so a broken entry fails on save
    rather than at 2 a.m. Raises ValueError."""
    if not _SLUG.match(s.slug or ''):
        raise ValueError('slug must be lower-case letters, digits and hyphens')
    loc = location(s)
    parse_cron(s.cron or '').next(dt.datetime.now(loc))  # raises for a date that never occurs, such as 30 February
    if s.profile_id is None:
        raise ValueError('profile is required')
    if not s.base_url or not profiles.valid_engagement(s.engagement):
        raise ValueError('target needs a url and an engagement id')
    if not isinstance(s.hosts, list) or not all(isinstance(h, str) for h in s.hosts):
        raise ValueError('hosts must be a list of strings')
    profiles.render(s.profile, VALIDATION_KEY, s.base_url, s.hosts, s.root_domain, s.engagement)


def _utc(t):
    if t.tzinfo is None or t.utcoffset() is None:
        raise ValueError('schedule: time must carry a time zone')
    return t.astimezone(dt.UTC)


def due(schedule, last, now, grace):
    """(slot, fire) for the latest slot in (last, now]. fire is False when there is no such slot or it is older
    than grace; a too-old slot is still returned so the caller can record that it was skipped. A last of None
    means the schedule has never fired and only slots within grace count. slot is in the schedule's zone.
    Raises ValueError."""
    cron, loc = parse_cron(schedule.cron), location(schedule)
    now = _utc(now)
    last = None if last is None else _utc(last)
    if last is None or now - last > RESTART_AFTER:
        last = now - grace
    slot = None
    nxt = cron.next(last.astimezone(loc))
    for _ in range(MAX_SLOT_WALK):
        if _utc(nxt) > now:
            break
        slot = nxt
        nxt = cron.next(nxt)
    if slot is None:
        return None, False
    return slot, now - _utc(slot) <= grace


def run_key(schedule_slug, slot):
    """The fixed run key of one slot of a schedule."""
    stamp = _utc(slot).strftime('%Y-%m-%dT%H:%M:%SZ')
    data = f'{SCHEDULE_KEY_TAG}\x00{schedule_slug}\x00{stamp}'.encode()
    return hashlib.sha256(data).hexdigest()[:16]
