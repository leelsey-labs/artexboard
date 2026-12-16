# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Badges and times for the board's pages. Every badge names its meaning in words; the tone only reinforces it. All values
may come from ARTEX and are escaped by format_html."""

import datetime as dt

from django.utils import timezone
from django.utils.html import format_html
from django.utils.timesince import timesince

from core.text import line

RUN_STATES = {
    'submitting': ('submitting', 'amber'), 'submit_failed': ('refused by ARTEX', 'red'), 'active': ('active', 'blue'),
    'finished': ('finished, collecting', 'quiet'), 'ingested': ('ready to report', 'amber'),
    'reported': ('reported', 'green'),
}
TASK_STATUSES = {
    'running': 'blue', 'planning': 'blue', 'queued': 'quiet', 'pending': 'quiet', 'done': 'green',
    'failed': 'red', 'timeout': 'red', 'cancelled': 'quiet',
}
VERIFICATION = {'verified': 'green', 'confirmed': 'green', 'refuted': 'red', 'failed': 'red'}
EVIDENCE = {
    'pass': ('evidence verified', 'green'), 'no-bound-traffic': ('no bound traffic', 'amber'),
    'fail': ('evidence failed', 'red'), 'not-run': ('evidence not verified', 'quiet'),
}
RISK = {'critical': 'red', 'high': 'red', 'medium': 'amber', 'low': 'quiet'}
SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')


def badge(text, tone='quiet'):
    return format_html('<span class="badge tone-{}">{}</span>', tone, line(str(text), 40))


def run_state(state):
    label, tone = RUN_STATES.get(state, (state, 'quiet'))
    return badge(label, tone)


def task_status(status, paused=False):
    status = str(status or '')
    if not status:
        return badge('not synced', 'quiet')
    out = badge(status, TASK_STATUSES.get(status, 'quiet'))
    if paused:
        out = format_html('{} {}', out, badge('paused', 'amber'))
    return out


def verification(status):
    status = str(status or '')
    return badge(status or 'unverified', VERIFICATION.get(status.lower(), 'quiet'))


def evidence(verify):
    if not verify:
        return badge('no evidence', 'red')
    label, tone = EVIDENCE.get(verify, (verify, 'quiet'))
    return badge(label, tone)


def risk(level):
    level = str(level or '')
    return badge(f'{level} risk' if level else 'risk unknown', RISK.get(level.lower(), 'quiet'))


def severity(sev):
    sev = str(sev or '').lower()
    cls = sev if sev in SEVERITIES else 'info'
    return format_html('<span class="badge sev-{}">{}</span>', cls, line(sev or 'unrated', 16))


def parse_time(value):
    """An aware datetime from a datetime or an ISO 8601 string, or None."""
    if isinstance(value, dt.datetime):
        return value if timezone.is_aware(value) else timezone.make_aware(value, dt.UTC)
    if not isinstance(value, str) or not value or value.startswith('0001-'):
        return None
    try:
        t = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return t if timezone.is_aware(t) else t.replace(tzinfo=dt.UTC)


def ago(value, now=None):
    """'4 minutes ago' with the exact time on hover; a dash when unknown."""
    t = parse_time(value)
    if t is None:
        return format_html('<span class="muted">{}</span>', '–')
    now = now or timezone.now()
    local = timezone.localtime(t)
    text = 'just now' if abs((now - t).total_seconds()) < 60 else f'{timesince(t, now).split(",")[0]} ago'
    if t > now + dt.timedelta(seconds=60):
        text = f'in {timesince(now, t).split(",")[0]}'
    return format_html('<time datetime="{}" title="{}">{}</time>', t.isoformat(),
                       local.strftime('%Y-%m-%d %H:%M:%S %Z'), text)
