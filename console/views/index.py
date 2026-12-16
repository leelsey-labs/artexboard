# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from core.access import member, need

from .. import gate
from ..pages import VIEW, live, render


def posture(client):
    """ARTEX's own count of unfinished tasks that run without the target gate or with turbo on."""
    return client.call('GET', ['target-gate', 'posture'])


@member
def index(request):
    need(request, VIEW)
    stats, error = live(lambda: gate.read(lambda c: {'stats': c.call('GET', ['stats']), 'posture': posture(c),
                                                     'health': c.health()}))
    return render(request, 'console/index.html', {'title': 'Console', 'error': error, **(stats or {})}, 'index')
