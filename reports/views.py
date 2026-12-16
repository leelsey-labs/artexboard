# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import hashlib

from django.contrib.admin.views.decorators import staff_member_required
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_GET

from .models import Report
from .render import ReportError, report_dir

CONTENT_TYPES = {
    'report.md': 'text/markdown; charset=utf-8',
    'report.html': 'text/html; charset=utf-8',
    'report.json': 'application/json',
    'manifest.json': 'application/json',
}


@require_GET
@staff_member_required
def download(request, pk, name):
    """One rendered file as an attachment. The path comes from the Report row; name only selects a known file."""
    if not request.user.has_perm('runs.view_run'):
        raise PermissionDenied
    report = get_object_or_404(Report.objects.select_related('run'), pk=pk)
    if name not in CONTENT_TYPES or (name != 'manifest.json' and name not in report.files):
        raise Http404('No such report file.')
    try:
        path = report_dir(report.run.key, report.report_id) / name
        data = path.read_bytes()
    except (ReportError, OSError):
        raise Http404('No such report file.') from None
    if name in report.files and hashlib.sha256(data).hexdigest() != report.files[name]:
        raise Http404('The report file does not match its recorded hash.')
    response = HttpResponse(data, content_type=CONTENT_TYPES[name])
    response['Content-Disposition'] = f'attachment; filename="{report.run.key}-{report.report_id}-{name}"'
    response['Content-Security-Policy'] = "default-src 'none'; sandbox"
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'no-store'
    return response
