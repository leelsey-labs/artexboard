# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Limits on the work a report template can make one render do: Django's filters with checks on their size, and
a budget of characters and loop items charged as each node renders. A template is written by people who may
publish reports but not run the board, so it must not be able to tie up or exhaust a worker."""

import functools
import re

from django import template
from django.template import defaultfilters
from django.template.defaulttags import ForNode, IfNode

register = template.Library()

MAX_VALUE = 4 << 20  # characters one filter may return
MAX_WIDTH = 10_000  # widths and precisions in filter arguments
MAX_WORK = 64 << 20  # characters rendered and loop items over one render, nested output counted at each level
_KEY = 'report_work'
_WIDTH_FILTERS = ('ljust', 'rjust', 'center', 'floatformat', 'stringformat')
REFUSED_FILTERS = ('random',)  # a report renders the same bytes every time


class TooMuch(template.TemplateSyntaxError):
    pass


def charge(context, n):
    state = context.render_context.dicts[0]
    left = state.get(_KEY, MAX_WORK) - n
    if left < 0:
        raise TooMuch('the template does more work than a report may')
    state[_KEY] = left


def _check_args(name, value, args):
    if name in _WIDTH_FILTERS and args:
        if any(int(d) > MAX_WIDTH for d in re.findall(r'\d+', str(args[0]))):
            raise TooMuch(f'|{name} may not use a width or precision above {MAX_WIDTH}')
    elif name == 'add' and args and hasattr(value, '__len__') and hasattr(args[0], '__len__'):
        if len(value) + len(args[0]) > MAX_VALUE:
            raise TooMuch('|add would build a value larger than a report may hold')
    elif name == 'join' and args and isinstance(value, (list, tuple)):
        if sum(len(str(v)) for v in value) + len(str(args[0])) * len(value) > MAX_VALUE:
            raise TooMuch('|join would build a value larger than a report may hold')


def _bounded(name, f):
    @functools.wraps(f)
    def wrapper(value, *args, **kwargs):
        _check_args(name, value, args)
        out = f(value, *args, **kwargs)
        if hasattr(out, '__len__') and len(out) > MAX_VALUE:
            raise TooMuch(f'|{name} built a value larger than a report may hold')
        return out
    return wrapper


def _refused(name):
    def f(value):
        raise template.TemplateSyntaxError(f'report templates may not use |{name}')
    return f


for _name, _f in defaultfilters.register.filters.items():
    register.filter(_name, _refused(_name) if _name in REFUSED_FILTERS else _bounded(_name, _f),
                    is_safe=getattr(_f, 'is_safe', False), needs_autoescape=getattr(_f, 'needs_autoescape', False),
                    expects_localtime=getattr(_f, 'expects_localtime', False))


class _Counted:
    """A loop's sequence, charged one unit an item, so a loop with no output still uses up the budget."""

    def __init__(self, inner):
        self.inner = inner

    def resolve(self, context, ignore_failures=False):
        values = self.inner.resolve(context, ignore_failures=ignore_failures)
        if values is not None and not hasattr(values, '__len__'):
            values = list(values)
        charge(context, len(values) if values is not None else 0)
        return values

    def __getattr__(self, name):
        return getattr(self.inner, name)


class _Charged(template.Node):
    """A node whose output is charged to the render's budget."""

    def __init__(self, node):
        self.node = node

    def render_annotated(self, context):
        out = self.node.render_annotated(context)
        charge(context, 1 + len(out))
        return out

    def render(self, context):
        return self.render_annotated(context)

    def get_nodes_by_type(self, nodetype):
        return self.node.get_nodes_by_type(nodetype)


def _nodelists(node):
    if isinstance(node, IfNode):
        return [nl for _, nl in node.conditions_nodelists]
    return [nl for attr in node.child_nodelists if (nl := getattr(node, attr, None)) is not None]


def bound(nodelist):
    """Charge every node of a compiled template's nodelist, nested ones included, to the render's budget."""
    for i, node in enumerate(nodelist):
        if isinstance(node, _Charged):
            continue
        for child in _nodelists(node):
            bound(child)
        if isinstance(node, ForNode):
            node.sequence = _Counted(node.sequence)
        nodelist[i] = _Charged(node)
