# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django import template

from core import ui
from core.text import line

register = template.Library()

register.filter('line', line)
register.filter('run_state', ui.run_state)
register.filter('verification', ui.verification)
register.filter('evidence', ui.evidence)
register.filter('risk', ui.risk)
register.filter('severity', ui.severity)
register.filter('ago', ui.ago)


@register.filter
def task_status(live):
    live = live if isinstance(live, dict) else {}
    return ui.task_status(live.get('status'), bool(live.get('paused')))


@register.filter
def badge(text, tone='quiet'):
    return ui.badge(text, tone)
