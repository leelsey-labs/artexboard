# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Loaded last into the HTML report engine so it replaces Django's own escape opt-outs: report text is untrusted,
so a template cannot mark it safe or turn autoescaping off."""

from django import template

register = template.Library()


def _refuse(name):
    def f(value):
        raise template.TemplateSyntaxError(f'HTML report templates may not use {name}: report text is untrusted')
    return f


register.filter('safe', _refuse('|safe'), is_safe=False)
register.filter('safeseq', _refuse('|safeseq'), is_safe=False)


@register.tag('autoescape')
def autoescape(parser, token):
    raise template.TemplateSyntaxError('HTML report templates may not use {% autoescape %}: report text is untrusted')
