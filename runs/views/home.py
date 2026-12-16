# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.template.response import TemplateResponse

from core.access import member

from ..overview import overview


@member
def home(request):
    """What waits on a person, runs in flight and system health; only the greeting for someone without
    runs.view_run."""
    data = overview() if request.user.has_perm('runs.view_run') else None
    return TemplateResponse(request, 'home.html', {'title': 'Overview', 'ov': data})
