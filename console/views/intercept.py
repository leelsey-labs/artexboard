# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Approval rules, the asset blocklist, the model judge, the tools that need approval, the target gate and the
decision history."""

from django import forms
from django.http import Http404
from django.urls import reverse

from artex.client import ArtexError
from core.access import member, need

from ..forms import JSONForm, Plain, as_json, text_field
from ..pages import VIEW, confirm_page, guarded_page, live, may, perm, render, tidy, weaken_page
from ..services import intercept as svc

MANAGE = perm('manage_intercept')


def _back():
    return reverse('console:intercept')


@member
def overview(request):
    need(request, VIEW)
    data, error = live(lambda: {'rules': svc.rules(), 'assets': svc.asset_rules(), 'judge': svc.judge(),
                                'tools': svc.tool_config(), 'exemptions': svc.exemptions(),
                                'history': svc.exemption_history()[:20], 'posture': svc.posture()})
    data = tidy(data or {}, 300)
    rules = sorted(data.get('rules') or [], key=lambda r: (r.get('priority') or 0))
    for r in rules:
        r['guard'] = bool(r.get('enabled')) and r.get('action') in ('deny', 'ask')
    return render(request, 'console/intercept.html', {
        'title': 'Approvals and intercept', 'error': error, **data, 'rules': rules,
        'judge_json': as_json(data.get('judge') or {}), 'can_manage': may(request, 'manage_intercept'),
        'can_weaken': may(request, 'weaken_guardrail')}, 'intercept')


class RuleForm(Plain):
    name = text_field('Name', 200)
    enabled = forms.BooleanField(required=False, initial=True)
    priority = forms.IntegerField(initial=0, min_value=-100000, max_value=100000)
    match_target = forms.ChoiceField(choices=[(x, x) for x in svc.RULE_TARGETS])
    match_type = forms.ChoiceField(choices=[(x, x) for x in svc.RULE_TYPES])
    pattern = text_field('Pattern', 2000)
    action = forms.ChoiceField(choices=[(x, x) for x in svc.RULE_ACTIONS])
    message = text_field('Message', 500, required=False)
    timeout_enabled = forms.BooleanField(required=False)
    timeout_seconds = forms.IntegerField(required=False, min_value=0, max_value=86400, initial=0)
    timeout_action = forms.ChoiceField(choices=[(x, x) for x in svc.TIMEOUT_ACTIONS])


def _rule_body(d):
    return {k: d[k] for k in RuleForm.base_fields} | {'timeout_seconds': d['timeout_seconds'] or 0}


@member
def rule_edit(request, rule_id=None):
    need(request, MANAGE)
    old = None
    rules, error = live(svc.rules)
    if rule_id:
        old = next((r for r in rules or [] if str(r.get('id')) == str(rule_id)), None)
        if old is None:
            raise Http404(error or 'no such rule')
    initial = {k: old.get(k) for k in RuleForm.base_fields} if old else None
    return guarded_page(request, 'Edit an approval rule' if old else 'Add an approval rule', _back(), RuleForm,
                        lambda who, d, reason: svc.save_rule(who, _rule_body(d), rule_id, reason),
                        lambda d: svc.rule_loosens(_rule_body(d), old, rules or ()), initial=initial,
                        intro='Rules run in priority order, highest first, and the first that matches decides. An '
                              'allow rule lets matching calls through without a person.')


@member
def rule_action(request, rule_id, what):
    need(request, MANAGE)
    rules, error = live(svc.rules)
    old = next((r for r in rules or [] if str(r.get('id')) == str(rule_id)), None)
    if old is None or what not in ('enable', 'disable', 'delete'):
        raise Http404(error or 'no such rule')
    name = tidy(old.get('name') or '', 120)
    if what == 'delete':
        loosening = svc.rule_loosens(None, old)
        apply = (lambda who, reason='': svc.delete_rule(who, rule_id, reason))
    else:
        loosening = svc.rule_loosens({**old, 'enabled': what == 'enable'}, old, rules or ())
        apply = (lambda who, reason='': svc.toggle_rule(who, rule_id, what == 'enable', reason))
    title = f'{what.capitalize()} rule {name}'
    if loosening:
        return weaken_page(request, title, _back(), apply, 'Done.', facts=[('Rule', name)])
    return confirm_page(request, title, _back(), apply, 'Done.', subject='Console', danger=what == 'delete')


class AssetRuleForm(Plain):
    kind = forms.ChoiceField(choices=[(k, k) for k in ('exact_domain', 'exact_ip', 'exact_url', 'domain_suffix',
                                                       'fuzzy_domain', 'fuzzy_ip', 'fuzzy_url', 'cidr')])
    pattern = text_field('Pattern', 500)
    note = text_field('Note', 500, required=False)
    enabled = forms.BooleanField(required=False, initial=True)


@member
def asset_rule_edit(request, rule_id=None):
    need(request, MANAGE)
    old = None
    if rule_id:
        rows, error = live(svc.asset_rules)
        old = next((r for r in rows or [] if str(r.get('id')) == str(rule_id)), None)
        if old is None:
            raise Http404(error or 'no such rule')
    initial = {k: old.get(k) for k in AssetRuleForm.base_fields} if old else None
    return guarded_page(request, 'Edit a blocked asset' if old else 'Block an asset', _back(), AssetRuleForm,
                        lambda who, d, reason: svc.save_asset_rule(who, d, rule_id, reason),
                        lambda d: bool(rule_id) or not d['enabled'], initial=initial,
                        intro='Blocked assets are refused for every task, whatever its scope.')


@member
def asset_rule_action(request, rule_id, what):
    need(request, MANAGE)
    if what == 'enable':
        return confirm_page(request, 'Enable the block', _back(),
                            lambda who: svc.toggle_asset_rule(who, rule_id, True), 'Done.')
    if what == 'disable':
        return weaken_page(request, 'Disable the block', _back(),
                           lambda who, reason: svc.toggle_asset_rule(who, rule_id, False, reason), 'Done.')
    if what == 'delete':
        return weaken_page(request, 'Delete the block', _back(),
                           lambda who, reason: svc.delete_asset_rule(who, rule_id, reason), 'Done.')
    raise Http404('no such action')


def _json(request, title, kind, read, apply, loosens, intro):
    need(request, MANAGE)
    current, error = live(read)
    if error:
        raise Http404(error)
    return guarded_page(request, title, _back(), JSONForm, lambda who, d, reason: apply(who, d['data'], reason),
                        lambda d: loosens(d['data'], current), initial={'data': as_json(current)},
                        form_kwargs={'kind': kind}, intro=intro)


@member
def judge_edit(request):
    return _json(request, 'The model judge', dict, svc.judge, svc.set_judge, svc.judge_loosens,
                 'The judge lets a model decide calls no rule matches; while it is off, ARTEX lets them run. Any '
                 'change while it is on, or turning it off, is a guardrail change.')


@member
def tools_edit(request):
    return _json(request, 'Tools that need approval', list, svc.tool_config, svc.set_tools,
                 lambda new, old: bool(set(old or []) - set(new)),
                 'A JSON list of tool names. Calls to a tool left off the list run without approval.')


def _exemptions_loosen(new, old):
    try:
        return bool(svc._pairs(new) - svc._pairs(old or []))
    except ArtexError:
        return True  # unreadable rows are refused when sent; never treat them as harmless


@member
def exemptions_edit(request):
    return _json(request, 'Target gate exemptions', list, lambda: svc.exemptions().get('exemptions') or [],
                 svc.set_exemptions,
                 _exemptions_loosen,
                 'A JSON list of {"host", "port", "note"}. Every task reaches these without approval.')


@member
def history(request):
    need(request, VIEW)
    g = request.GET
    try:
        page = max(1, int(g.get('page') or 1))
    except ValueError:
        page = 1
    task = g.get('task') or ''
    r, error = live(lambda: svc.history(page, g.get('status') or '', g.get('source') or '', g.get('by') or '',
                                        task))
    r = tidy(r or {}, 300)
    items = r.get('items') or []
    return render(request, 'console/history.html', {
        'title': 'Approval history', 'items': items, 'error': error, 'page': page, 'task': task,
        'more': len(items) >= 50, 'status': g.get('status') or '', 'source': g.get('source') or '',
        'by': g.get('by') or '', 'statuses': svc.HISTORY_STATUS, 'sources': svc.HISTORY_SOURCE,
        'deciders': svc.HISTORY_DECIDER, 'can_weaken': may(request, 'weaken_guardrail')}, 'intercept')


@member
def always_allow(request, approval_id):
    return weaken_page(request, 'Always allow this command', reverse('console:history'),
                       lambda who, reason: svc.always_allow(who, approval_id, reason),
                       'Saved a permanent allow rule; the held call itself still waits for a decision.',
                       facts=[('Held call', approval_id)])
