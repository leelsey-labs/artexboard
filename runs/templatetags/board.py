# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django import template

from ..overview import overview

register = template.Library()


@register.simple_tag(takes_context=True)
def board_overview(context):
    """The overview data, or None for someone without runs.view_run."""
    request = context['request']
    if not request.user.has_perm('runs.view_run'):
        return None
    if not hasattr(request, '_board_overview'):
        request._board_overview = overview()  # the page uses it twice
    return request._board_overview
