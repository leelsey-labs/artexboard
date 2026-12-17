# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from core.access import member, need

from collections import defaultdict

from .. import gate
from ..pages import VIEW, live, render, tidy

TOKEN_DAYS = 30


def posture(client):
    """ARTEX's own count of unfinished tasks that run without the target gate or with turbo on."""
    return client.call('GET', ['target-gate', 'posture'])


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0


def usage(r):
    """Token use per profile and per day, newest day first, with the busiest day as the scale."""
    r = r if isinstance(r, dict) else {}
    profiles = [p for p in tidy(r.get('by_profile') or [], 120) if isinstance(p, dict)]
    days = defaultdict(lambda: [0, 0])
    for d in r.get('daily') or []:
        if isinstance(d, dict) and isinstance(d.get('date'), str):
            days[d['date'][:10]][0] += _num(d.get('input_tokens'))
            days[d['date'][:10]][1] += _num(d.get('output_tokens'))
    rows = [{'date': k, 'input': v[0], 'output': v[1], 'total': v[0] + v[1]}
            for k, v in sorted(days.items(), reverse=True)[:TOKEN_DAYS]]
    return {'profiles': profiles, 'days': rows, 'peak': max([x['total'] for x in rows] or [0]) or 1,
            'total': sum(_num(p.get('input_tokens')) + _num(p.get('output_tokens')) for p in profiles),
            'cost': round(sum(_num(p.get('cost_eur')) for p in profiles), 2)}


@member
def index(request):
    need(request, VIEW)
    stats, error = live(lambda: gate.read(lambda c: {'stats': c.call('GET', ['stats']), 'posture': posture(c),
                                                     'health': c.health()}))
    tokens, token_error = live(lambda: gate.read(lambda c: c.call('GET', ['tokens', 'usage'], {'days': TOKEN_DAYS})))
    return render(request, 'console/index.html', {'title': 'Console', 'error': error, **(stats or {}),
                                                  'usage': usage(tokens), 'token_error': token_error,
                                                  'token_days': TOKEN_DAYS}, 'index')
