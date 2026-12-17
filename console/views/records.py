# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""LLM records (full prompts and replies: raw), the command log and ARTEX's own log."""

from django.urls import reverse

from core.access import member, need
from core.text import clean
from runs.views.common import actor

from ..forms import as_json
from ..pages import VIEW, confirm_page, live, may, perm, render, tidy
from ..services import data as svc
from .common import page_number

RAW = perm('view_raw')


@member
def llm_records(request):
    need(request, RAW)
    task, model = (request.GET.get(k, '').strip()[:100] for k in ('task', 'model'))
    page = page_number(request)
    r, error = live(lambda: svc.llm_records(task, model, page))
    r = tidy(r or {}, 300)
    return render(request, 'console/data/llm_records.html', {
        'title': 'LLM records', 'rows': r.get('records') or [], 'total': r.get('total') or 0, 'error': error,
        'page': page, 'more': page * 50 < (r.get('total') or 0), 'task': task, 'model': model,
        'can_delete': may(request, 'manage_system')}, 'data')


@member
def llm_record(request, record_id):
    need(request, RAW)
    r, error = live(lambda: svc.llm_record(actor(request), record_id))
    return render(request, 'console/data/llm_record.html', {
        'title': f'LLM record {record_id}', 'error': error, 'meta': tidy({k: v for k, v in (r or {}).items()
                                                                          if not k.endswith('_body')}, 300),
        'request_body': clean(str((r or {}).get('request_body') or ''))[:2_000_000],
        'response_body': clean(str((r or {}).get('response_body') or ''))[:2_000_000]}, 'data')


@member
def llm_delete(request, task_id):
    need(request, perm('manage_system'))
    return confirm_page(request, f'Delete the LLM records of task {task_id}', reverse('console:llm_records'),
                        lambda who: svc.delete_llm_records(who, task_id), 'Deleted.', danger=True, submit='Delete')


@member
def commands(request):
    need(request, VIEW)
    task, q = (request.GET.get(k, '').strip()[:200] for k in ('task', 'q'))
    page = page_number(request)
    r, error = live(lambda: svc.commands(task, q, page))
    stats, _ = live(svc.command_stats)
    rows = [{**tidy({k: v for k, v in c.items() if k != 'output'}, 300),
             'output': clean(str(c.get('output') or ''))[:4000]} for c in (r or {}).get('commands') or []
            if isinstance(c, dict)]
    total = (r or {}).get('total') or 0
    return render(request, 'console/data/commands.html', {
        'title': 'Commands', 'rows': rows, 'total': total, 'error': error, 'page': page,
        'more': page * 50 < total, 'task': task, 'q': q, 'stats': tidy(stats or [], 80)[:30]}, 'data')


@member
def logs(request):
    need(request, VIEW)
    r, error = live(lambda: svc.logs(500))
    items = (r or {}).get('items') or []
    lines = [clean(i if isinstance(i, str) else as_json(i))[:4000] for i in items]
    return render(request, 'console/data/logs.html', {'title': 'ARTEX log', 'lines': lines, 'error': error},
                  'data')
