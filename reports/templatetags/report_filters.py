# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Markdown filters for untrusted text: code puts it in one inline code span, fenced in a fenced block, so it cannot
form links, images or HTML."""

from django import template

register = template.Library()


def _longest_run(s, c):
    best = cur = 0
    for ch in s:
        cur = cur + 1 if ch == c else 0
        best = max(best, cur)
    return best


@register.filter(name='code')
def md_code(value):
    s = ' '.join(str(value if value is not None else '').split())
    if not s:
        return '–'
    fence = '`' * (_longest_run(s, '`') + 1)
    pad = ' ' if s.startswith('`') or s.endswith('`') else ''
    return fence + pad + s + pad + fence


@register.filter(name='fenced')
def md_block(value):
    s = str(value if value is not None else '')
    if not s.strip():
        return '_(empty)_'
    fence = '`' * max(3, _longest_run(s, '`') + 1)
    return fence + 'text\n' + s.rstrip('\n') + '\n' + fence


@register.filter(name='human_bytes')
def human_bytes(n):
    try:
        n = int(n)
    except (TypeError, ValueError):
        n = 0
    if n >= 1 << 20:
        return f'{n / (1 << 20):.1f} MiB'
    if n >= 1 << 10:
        return f'{n / (1 << 10):.1f} KiB'
    return f'{n} B'
