# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Email ARTEXBOARD_NOTIFY_EMAILS when something new waits on a person: an item joins the overview's queue, or
more tool calls are held for a run. The daemon calls notify after each loop. What was waiting at the last send is
kept in DATA_DIR, so a restart does not repeat it, and an item that leaves the queue and comes back is sent again.

Only text the board wrote goes out. Questions and tool inputs were written from what the target returned, so they
stay on the board."""

import json

from django.conf import settings
from django.core.mail import send_mail

from core.files import write_json
from runs.overview import waiting

STATE_FILE = 'notified.json'


def _path():
    return settings.DATA_DIR / STATE_FILE


def _load():
    try:
        data = json.loads(_path().read_text())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return {}  # sending what still waits once more beats never sending again
    return {str(k): v for k, v in data.items() if isinstance(v, int)} if isinstance(data, dict) else {}


def _link(path):
    return f'{settings.SITE_URL}{path}' if settings.SITE_URL else ''


def message(items):
    lines = []
    for i in items:
        lines.append(f'{i["kind"]}{": " + i["sub"] if i.get("sub") else ""}')
        lines.append(f'  {i["meta"]}')
        if link := _link(i['url']):
            lines.append(f'  {link}')
        lines.append('')
    home = _link('/')
    lines.append(f'Everything that waits on you is on the overview{": " + home if home else ""}.')
    n = len(items)
    subject = f'artexboard: {n} new item{"s" if n != 1 else ""} wait{"s" if n == 1 else ""} on you'
    return subject, '\n'.join(lines)


def daemon_stopped():
    """Tell ARTEXBOARD_NOTIFY_EMAILS that the daemon is down for good; its service runs this when it stops
    restarting it, as the daemon cannot send this itself."""
    home = _link('/')
    body = ('The daemon failed again and again, and its service stopped restarting it. Until it runs, runs are not '
            'synced, time limits are not kept, schedules do not start and nobody is emailed about waiting work.\n\n'
            'Its log says why, for example: journalctl -u artexboard-daemon\n')
    if home:
        body += f'\nThe board: {home}\n'
    send_mail('artexboard: the daemon has stopped', body, None, settings.NOTIFY_EMAILS)


def notify(now=None):
    """Send what is new since the last send; returns how many items went out. Raises if sending fails, and then
    sends the same items on the next call."""
    if not settings.NOTIFY_EMAILS:
        return 0
    items = [i for i in waiting(now) if i.get('email', True)]
    seen = _load()
    fresh = [i for i in items if i.get('level', 1) > seen.get(i['key'], 0)]
    if fresh:
        subject, body = message(fresh)
        send_mail(subject, body, None, settings.NOTIFY_EMAILS)
    current = {i['key']: i.get('level', 1) for i in items}
    if current != seen:
        write_json(_path(), current)
    return len(fresh)
