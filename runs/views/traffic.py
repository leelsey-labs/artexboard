# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""HAR captures of a run's traffic. They hold raw requests and responses, cookies and tokens included, so taking
and reading one needs console.view_raw and each is audited."""

from django.contrib import messages
from django.http import FileResponse
from django.shortcuts import get_object_or_404, redirect
from django.views.decorators.http import require_POST

from core.access import member
from core.access import need as need_any

from ..models import Run, TrafficCapture
from ..services import har
from .common import FAILURES, actor, fail, need

VIEW_RAW = 'console.view_raw'


def _need_raw(request):
    need(request, 'view_run')
    need_any(request, VIEW_RAW)


@member
@require_POST
def capture(request, pk):
    _need_raw(request)
    run = get_object_or_404(Run, pk=pk)
    try:
        cap = har.capture(actor(request), run)
        note = f', cut short: {cap.truncated}' if cap.truncated else ''
        messages.success(request, f'Kept {cap.entries} recorded request(s) of run {run.key} as a HAR file{note}.')
    except FAILURES as exc:
        fail(request, exc)
    return redirect('runs:detail', run.pk)


@member
def download(request, pk, cid):
    _need_raw(request)
    cap = get_object_or_404(TrafficCapture.objects.select_related('run'), pk=cid, run_id=pk)
    try:
        f = har.open_capture(actor(request), cap)
    except FAILURES as exc:
        fail(request, exc)
        return redirect('runs:detail', pk)
    resp = FileResponse(f, as_attachment=True, filename=f'{cap.run.key}-{cap.sha256[:12]}.har',
                        content_type='application/json')
    resp['Cache-Control'] = 'no-store'
    return resp
