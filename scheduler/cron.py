# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Standard five-field cron expressions: minute hour day-of-month month day-of-week. Fields take *, numbers, a-b
ranges, /n steps and lists. Day-of-week runs 0-7 with both 0 and 7 meaning Sunday. When both day fields are
restricted, a day matching either one fires, as in cron(8)."""

import datetime as dt
import json
import re

# Any valid expression fires within this span (29 February recurs at least every eight years).
MAX_SEARCH_DAYS = 8 * 366

_FIELDS = (('minute', 0, 59), ('hour', 0, 23), ('day of month', 1, 31), ('month', 1, 12), ('day of week', 0, 7))
_INT = re.compile(r'^[+-]?[0-9]+$')
_MINUTE = dt.timedelta(minutes=1)


def _q(s):
    return json.dumps(s, ensure_ascii=False)


def _atoi(s):
    """strconv.Atoi: optional sign, ASCII digits, int64 range."""
    if not _INT.match(s):
        return None
    n = int(s)
    return n if -(1 << 63) <= n < (1 << 63) else None


def _num(s, name, lo, hi):
    n = _atoi(s)
    if n is None or n < lo or n > hi:
        raise ValueError(f'{name}: {_q(s)} is not in {lo}-{hi}')
    return n


def _parse_field(s, name, fmin, fmax):
    bits = 0
    for item in s.split(','):
        rng, has_step, step_str = item.partition('/')
        step = 1
        if has_step:
            n = _atoi(step_str)
            if n is None or n < 1:
                raise ValueError(f'{name}: invalid step {_q(step_str)}')
            step = n
        lo, hi = fmin, fmax
        if rng == '*':
            pass
        elif '-' in rng:
            a, _, b = rng.partition('-')
            lo, hi = _num(a, name, fmin, fmax), _num(b, name, fmin, fmax)
            if lo > hi:
                raise ValueError(f'{name}: range {_q(rng)} runs backwards')
        else:
            lo = hi = _num(rng, name, fmin, fmax)
            if has_step:
                hi = fmax
        for v in range(lo, hi + 1, step):
            bits |= 1 << v
    if not bits:
        raise ValueError(f'{name}: matches nothing')
    return bits


def _values(bits, hi):
    return [v for v in range(hi + 1) if bits & (1 << v)]


class Cron:
    def __init__(self, minute, hour, dom, month, dow, dom_any, dow_any):
        self.minute, self.hour, self.dom, self.month, self.dow = minute, hour, dom, month, dow
        self.dom_any, self.dow_any = dom_any, dow_any
        self._hours, self._minutes = _values(hour, 23), _values(minute, 59)

    def _day_matches(self, d):
        dom = bool(self.dom & (1 << d.day))
        dow = bool(self.dow & (1 << ((d.weekday() + 1) % 7)))
        # Vixie cron: a day field starting with "*" (including "*/n") joins with AND, so its own set still
        # applies; two restricted fields join with OR.
        if self.dom_any or self.dow_any:
            return dom and dow
        return dom or dow

    def next(self, t):
        """The first matching minute strictly after the aware datetime t, in t's zone. A wall time skipped by a
        daylight-saving change fires once, when the clocks go forward. Raises ValueError."""
        loc = t.tzinfo
        if loc is None or t.utcoffset() is None:
            raise ValueError('cron: time must carry a time zone')
        start_utc = t.astimezone(dt.UTC).replace(second=0, microsecond=0) + _MINUTE
        start = start_utc.astimezone(loc)
        day = start.date()
        for i in range(MAX_SEARCH_DAYS):
            d = day + dt.timedelta(days=i)
            if not self.month & (1 << d.month) or not self._day_matches(d):
                continue
            for h in self._hours:
                for m in self._minutes:
                    cand = dt.datetime(d.year, d.month, d.day, h, m, tzinfo=loc)
                    cand_utc = cand.astimezone(dt.UTC)
                    real = cand_utc.astimezone(loc)
                    if real.hour != h or real.minute != m:
                        real = _gap_end(cand_utc, loc, cand.replace(tzinfo=None))
                        cand_utc = real.astimezone(dt.UTC)
                    if cand_utc < start_utc:
                        continue
                    return real
        raise ValueError('cron: no matching time within eight years')


def _gap_end(u, loc, wall):
    """The instant the clocks jump past wall, a time a daylight-saving change skips; u is an instant after it."""
    while (u - _MINUTE).astimezone(loc).replace(tzinfo=None) >= wall:
        u -= _MINUTE
    return u.astimezone(loc)


def parse_cron(expr):
    """Parse a five-field expression. Raises ValueError."""
    parts = expr.split()
    if len(parts) != len(_FIELDS):
        raise ValueError(f'cron {_q(expr)}: want 5 fields (minute hour day-of-month month day-of-week)')
    sets = []
    for p, (name, lo, hi) in zip(parts, _FIELDS):
        try:
            sets.append(_parse_field(p, name, lo, hi))
        except ValueError as exc:
            raise ValueError(f'cron {_q(expr)}: {exc}') from None
    if sets[4] & (1 << 7):
        sets[4] |= 1
    return Cron(*sets, parts[2].startswith('*'), parts[4].startswith('*'))
