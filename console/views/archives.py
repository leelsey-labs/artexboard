# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Archived tasks: cold packages ARTEX keeps, which can be restored or deleted."""

from django.http import Http404
from django.urls import reverse
from django.views.decorators.http import require_POST

from core.access import member, need

from ..pages import VIEW, act, live, may, perm, render, tidy
from ..services import tasks as svc

STATES = ('queued', 'running', 'archived', 'restoring', 'restored', 'deleting', 'failed')


@member
def archive_list(request):
    need(request, VIEW)
    q, state = (request.GET.get('q') or '').strip()[:200], request.GET.get('state') or ''
    try:
        page = max(1, int(request.GET.get('page') or 1))
    except ValueError:
        page = 1
    r, error = live(lambda: svc.archives(q, state if state in STATES else '', page))
    r = tidy(r or {}, 300)
    return render(request, 'console/tasks/archives.html', {
        'title': 'Archived tasks', 'rows': r.get('items') or [], 'total': r.get('total') or 0, 'page': page,
        'more': page * 50 < (r.get('total') or 0), 'q': q, 'state': state, 'states': STATES, 'error': error,
        'can_manage': may(request, 'manage_tasks')}, 'tasks')


@member
@require_POST
def archive_bulk(request):
    need(request, perm('manage_tasks'))
    action = request.POST.get('action')
    if action not in ('restore', 'delete'):
        raise Http404('no such action')
    picked = request.POST.getlist('pk')
    return act(request, lambda who: svc.archive_action(who, action, picked),
               f'{"Restoring" if action == "restore" else "Deleting"} {len(picked)} archive(s).',
               reverse('console:archives'))
