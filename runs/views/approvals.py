# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Tool calls ARTEX holds for a human. Allowing pins the SHA-256 of the input shown; an input too long to review on
the page can only be denied here."""

import json
import re

from django.contrib import messages
from django.http import Http404
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.views.decorators.http import require_POST

from core.access import member
from core.pages import stamp
from core.text import clean, line

from .. import services
from ..forms import DecideForm
from ..models import Run
from .common import FAILURES, actor, fail, need

MAX_APPROVAL_INPUT = 64 << 10
SHA256 = re.compile(r'^[0-9a-f]{64}\Z')


def input_text(approval):
    return json.dumps(approval.get('tool_input'), ensure_ascii=False, indent=2)


def _decide(request):
    need(request, 'decide_approval')
    form = DecideForm(request.POST)
    if not form.is_valid():
        messages.error(request, 'That decision was incomplete; nothing was sent.')
        return form.cleaned_data.get('run')
    d = form.cleaned_data
    try:
        if d['decision'] == 'allow':
            p = next((x for x in services.list_approvals() if x.get('id') == d['approval_id']), None)
            if p is not None and len(input_text(p)) > MAX_APPROVAL_INPUT:
                raise services.ServiceError('this input is too long to review here; deny it or decide it in ARTEX')
        services.decide(actor(request), d['approval_id'], d['decision'], expected_sha256=d['input_sha256'])
        verb = 'Allowed' if d['decision'] == 'allow' else 'Denied'
        messages.success(request, f'{verb} tool call {d["approval_id"]}.')
    except FAILURES as exc:
        fail(request, exc)
    return d['run']


def rows(raw):
    """Held tool calls for display, each with the run of its task."""
    task_ids = {str(p.get('task_id') or '') for p in raw}
    runs = {r.task_id: r for r in Run.objects.filter(task_id__in=task_ids).order_by('created_at')}
    pending = []
    for p in raw:
        text = input_text(p)
        risk = p.get('risk') if isinstance(p.get('risk'), dict) else {}
        reasons = risk.get('reasons') if isinstance(risk.get('reasons'), list) else []
        pending.append({
            'id': p.get('id'), 'task_id': line(str(p.get('task_id') or ''), 20),
            'run': runs.get(str(p.get('task_id') or '')),
            'agent': line(p.get('agent_name') or '', 60), 'tool': line(p.get('tool_name') or '', 60),
            'risk': line(str(risk.get('level') or ''), 16),
            'score': risk.get('score') if isinstance(risk.get('score'), int) else None,
            'reasons': [line(str(x), 60) for x in reasons[:8]],
            'created': p.get('created_at') or '', 'input': clean(text[:MAX_APPROVAL_INPUT]),
            'reviewable': len(text) <= MAX_APPROVAL_INPUT, 'sha': services.tool_input_sha256(p),
        })
    return pending


@member
def approvals(request):
    need(request, 'view_run')
    if request.method == 'POST':
        run = _decide(request)
        if run is not None and Run.objects.filter(pk=run).exists():
            return redirect('runs:detail', run)
        return redirect('runs:approvals')
    error = ''
    try:
        pending = rows(services.list_approvals())
    except FAILURES as exc:
        error, pending = line(str(exc), 300), []
    return TemplateResponse(request, 'runs/approvals.html', {
        'pending': pending, 'error': error, 'title': 'Approvals',
        'can_decide': request.user.has_perm('runs.decide_approval'),
        'stamp': stamp([(p['id'], p['sha']) for p in pending], bool(error))})


MAX_BULK_DECIDE = 100


@member
@require_POST
def bulk_decide(request):
    """Decide several held calls, each pinned to the input hash shown on the page. A call too long to review is
    only ever denied."""
    need(request, 'decide_approval')
    decision = request.POST.get('decision')
    if decision not in ('allow', 'deny'):
        raise Http404('no such decision')
    picks = request.POST.getlist('pick')[:MAX_BULK_DECIDE]
    done = skipped = 0
    held = {}
    if decision == 'allow':
        try:
            held = {str(p.get('id')): p for p in services.list_approvals()}
        except FAILURES as exc:
            fail(request, exc)
            return redirect('runs:approvals')
    for pick in picks:
        aid, _, rest = pick.partition(':')
        sha = rest.partition(':')[0]
        # The hash pin and the length limit are the server's to enforce, whatever the page sent.
        if not aid.isdigit() or not SHA256.match(sha):
            fail(request, 'a selection was incomplete; nothing was sent for it')
            continue
        if decision == 'allow' and len(input_text(held.get(aid) or {})) > MAX_APPROVAL_INPUT:
            skipped += 1
            continue
        try:
            services.decide(actor(request), aid, decision, expected_sha256=sha)
            done += 1
        except FAILURES as exc:
            fail(request, exc, f'approval {line(aid, 20)}: ')
    if done:
        messages.success(request, f'{"Allowed" if decision == "allow" else "Denied"} {done} call(s).')
    if skipped:
        messages.warning(request, f'Skipped {skipped} call(s) too long to review here; deny them or decide them one '
                                  'by one.')
    return redirect('runs:approvals')
