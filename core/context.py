# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.utils import timezone

from .access import may_administer, may_use

CREATION_YEAR = 2026
REFRESH_HEADER = 'X-Board-Refresh'  # sent by app.js when a page checks itself
# url name prefix within the runs namespace: menu section
RUN_SECTIONS = (('approvals', 'approvals'), ('question', 'questions'), ('answer', 'questions'),
                ('finding', 'findings'), ('triage', 'findings'), ('profile', 'profiles'))
SECTIONS = {'reports': 'reports', 'scheduler': 'schedules', 'artex': 'artex', 'llm': 'llm', 'search': 'search',
            'accounts': 'account', 'console': 'console', 'engagements': 'engagements'}


def section(match):
    if match is None:
        return ''
    name = match.url_name or ''
    if match.namespace == 'runs':
        return next((s for prefix, s in RUN_SECTIONS if name.startswith(prefix)), 'runs')
    if not match.namespace:
        return 'home' if name == 'home' else ''
    return SECTIONS.get(match.namespace, '')


def board(request):
    """The menu (what this user may open, and where they are) and the footer year. A page that checks itself for
    changes leaves messages for the next page someone opens."""
    user = getattr(request, 'user', None)
    out = {'copyright_year': max(timezone.localdate().year, CREATION_YEAR),
           'live_refresh': request.headers.get(REFRESH_HEADER) == '1'}
    if user is None or not may_use(user):
        return out
    perm = user.has_perm
    out['nav'] = {
        'section': section(getattr(request, 'resolver_match', None)),
        'runs': perm('runs.view_run'),
        'questions': perm('runs.view_question'),
        'findings': perm('runs.view_finding'),
        'reports': perm('reports.view_report') or perm('runs.view_run'),
        'schedules': perm('scheduler.view_schedule'),
        'profiles': perm('runs.view_checkprofile'),
        'artex': perm('artex.view_connection') or perm('artex.manage_connection'),
        'llm': perm('llm.view_profile') or perm('llm.manage_llm'),
        'console': perm('console.view_console'),
        'engagements': perm('engagements.view_engagement'),
        'admin': may_administer(user),
    }
    return out
