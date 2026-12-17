# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Rewrite rules and tamper hooks: changes the proxy makes to traffic on its way to and from a target."""

from django import forms
from django.http import Http404
from django.urls import reverse

from core.access import member, need
from core.pages import form_page

from ..forms import as_json
from ..pages import VIEW, act, confirm_page, json_page, live, may, perm, render, tidy
from ..services import data as svc

MANAGE = perm('manage_traffic')
TEMPLATES = {
    'rewrite': {'name': '', 'enabled': False, 'phase': 'request', 'priority': 0, 'matchers': [], 'actions': [],
                'note': ''},
    'hook': {'name': '', 'enabled': False, 'phase': 'request', 'priority': 0, 'matchers': [], 'source': '',
             'note': ''},
}


def _kind(kind):
    if kind not in svc.TRAFFIC_RULES:
        raise Http404('no such kind')
    return kind


def _back():
    return reverse('console:traffic_rules')


@member
def overview(request):
    need(request, VIEW)
    rewrite, error = live(lambda: svc.traffic_rules('rewrite')[0])
    hooks, hook_error = live(lambda: svc.traffic_rules('hook'))
    rows, raw = hooks or ([], {})
    return render(request, 'console/data/traffic_rules.html', {
        'title': 'Traffic rules', 'rewrite': tidy(rewrite or [], 300), 'hooks': tidy(rows, 300),
        'hooks_on': raw.get('enabled_by_env'), 'error': error or hook_error,
        'can_manage': may(request, 'manage_traffic')}, 'data')


@member
def edit(request, kind, rule_id=None):
    need(request, MANAGE)
    kind = _kind(kind)
    initial = TEMPLATES[kind]
    if rule_id:
        rows, error = live(lambda: svc.traffic_rules(kind)[0])
        initial = next((r for r in rows or [] if str(r.get('id')) == str(rule_id)), None)
        if initial is None:
            raise Http404(error or 'no such rule')
        initial = {k: v for k, v in initial.items() if k not in ('id', 'created_at', 'updated_at', 'version')}
    return json_page(request, f'{"Edit" if rule_id else "Add"} a {"rewrite rule" if kind == "rewrite" else "hook"}',
                     _back(), initial, lambda who, body: svc.save_traffic_rule(who, kind, body, rule_id), 'Saved.',
                     intro='These change traffic between the agents and the target. New ones start disabled.')


class RollbackForm(forms.Form):
    version = forms.IntegerField(min_value=1)


@member
def action(request, kind, rule_id, what):
    need(request, MANAGE)
    kind = _kind(kind)
    if what == 'rollback' and kind == 'hook':
        versions, _ = live(lambda: svc.hook_versions(rule_id))
        form = RollbackForm(request.POST or None)
        if request.method == 'POST' and form.is_valid():
            v = form.cleaned_data['version']
            return act(request, lambda who: svc.traffic_rule_action(who, kind, rule_id, 'rollback', v),
                       f'Rolled back to version {v}.', _back())
        return form_page(request, form, 'Roll back a hook', subject=f'Hook {rule_id}', back=_back(),
                         submit='Roll back', quote=as_json(tidy(versions or {}, 300))[:20000],
                         quote_label='Versions')
    if what not in ('enable', 'disable', 'delete'):
        raise Http404('no such action')
    return confirm_page(request, f'{what.capitalize()} {kind} {rule_id}', _back(),
                        lambda who: svc.traffic_rule_action(who, kind, rule_id, what), 'Done.',
                        danger=what != 'disable')
