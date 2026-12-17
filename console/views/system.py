# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""ARTEX's system pages, driven by services.system.SPEC."""

from django import forms
from django.http import Http404, HttpResponseNotAllowed
from django.urls import reverse
from django.views.decorators.http import require_POST

from core.access import member, need
from core.pages import form_page
from core.text import clean

from ..forms import JSONForm, as_json
from ..pages import VIEW, act, confirm_page, guarded_page, json_page, live, may, perm, render, tidy, weaken_page
from ..services import system as svc
from .common import page_number

MANAGE = perm('manage_system')


def _spec(name):
    if name not in svc.SPEC:
        raise Http404('no such page')
    return svc.SPEC[name]


def _back(name):
    return reverse('console:system', args=[name])


@member
def index(request):
    need(request, VIEW)
    return render(request, 'console/system/index.html', {
        'title': 'System', 'collections': [(k, v['title']) for k, v in svc.SPEC.items()],
        'settings': [(k, v[1]) for k, v in svc.SETTINGS.items()]}, 'system')


@member
def collection(request, name):
    need(request, VIEW)
    s = _spec(name)
    rows, error = live(lambda: svc.items(name))
    shown = []
    for x in tidy(rows or [], 300):
        shown.append({'id': x.get(s['id']), 'label': x.get(s['label']) or x.get(s['id']),
                      'fields': [(k, x.get(k)) for k in s['fields'] if x.get(k) not in (None, '', [])],
                      'json': as_json(x)})
    return render(request, 'console/system/collection.html', {
        'title': s['title'], 'name': name, 'rows': shown, 'error': error, 'spec': s,
        'actions': sorted(s.get('actions', {})), 'can_manage': may(request, 'manage_system')}, 'system')


@member
def edit(request, name, item_id=None):
    need(request, MANAGE)
    s = _spec(name)
    old = None
    if item_id:
        old, error = live(lambda: svc.item(name, item_id))
        if old is None:
            raise Http404(error or 'no such item')
        if not s.get('save'):
            raise Http404('this cannot be edited here')
    return guarded_page(request, f'{"Edit" if item_id else "Add"}: {s["title"]}', _back(name), JSONForm,
                        lambda who, d, reason: svc.save(who, name, d['data'], item_id, reason),
                        lambda d: svc.loosens(name, d['data'], old),
                        initial={'data': as_json(svc.editable(old) if old else s.get('template') or {})},
                        intro=s.get('note', ''))


@member
def action(request, name, item_id, what):
    need(request, MANAGE)
    s = _spec(name)
    if what != 'delete' and what not in s.get('actions', {}):
        raise Http404('no such action')
    return confirm_page(request, f'{what.capitalize()} {item_id}', _back(name),
                        lambda who: svc.act(who, name, item_id, what),
                        lambda r: f'{what.capitalize()}: done.' if not isinstance(r, dict) or r.get('ok', True)
                        else f'{what.capitalize()} failed: {tidy(str(r.get("error") or ""), 300)}',
                        danger=what == 'delete', submit=what.capitalize())


@member
def setting(request, key):
    need(request, VIEW)
    if key not in svc.SETTINGS:
        raise Http404('no such setting')
    current, error = live(lambda: svc.setting(key))
    if request.method == 'POST' or request.GET.get('edit'):
        need(request, MANAGE)
        return guarded_page(request, svc.SETTINGS[key][1], reverse('console:setting', args=[key]), JSONForm,
                            lambda who, d, reason: svc.save_setting(who, key, d['data'], reason),
                            lambda d: svc.setting_loosens(key, d['data'], current),
                            initial={'data': as_json(current or {})}, form_kwargs={'kind': dict},
                            intro=' '.join(filter(None, (svc.SETTINGS[key][2], 'Turning on web search, keeping '
                                                         'constraints from the agents, or changing traffic capture, '
                                                         'model records, retention or the global proxy is a '
                                                         'guardrail change.' if key == 'general' else ''))))
    return render(request, 'console/system/setting.html', {
        'title': svc.SETTINGS[key][1], 'key': key, 'body': as_json(tidy(current or {}, 2000)), 'error': error,
        'tests': sorted(svc.TESTS), 'can_manage': may(request, 'manage_system')}, 'system')


@member
def run_test(request, key):
    need(request, MANAGE)
    if key not in svc.TESTS:
        raise Http404('no such test')
    back = reverse('console:setting', args=['general'])
    if key in svc.PRUNES:
        return weaken_page(request, 'Prune traffic past its retention', back,
                           lambda who, reason: svc.run_test(who, key, reason), 'Pruned.',
                           intro='Traffic older than the retention period goes, including what board runs and '
                                 'their findings point at.')
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])
    return act(request, lambda who: svc.run_test(who, key),
               lambda r: f'{key}: ' + as_json(tidy(r or {}, 300))[:500], reverse('console:setting', args=['general']))


# Agents.

@member
def agent(request, key):
    need(request, VIEW)
    data, error = live(lambda: svc.agent(key))
    d = (data or {}).get('detail') or {}
    return render(request, 'console/system/agent.html', {
        'title': f'Agent {tidy(key, 80)}', 'key': key, 'error': error,
        'agent': tidy(d.get('agent') or {}, 300), 'prompt': clean(str(d.get('prompt') or ''))[:200000],
        'triggers': [{**tidy(t, 300), 'json': as_json(tidy(t, 300))} for t in (data or {}).get('triggers') or []],
        'parts': sorted(svc.AGENT_PARTS), 'resets': sorted(svc.AGENT_RESETS),
        'can_manage': may(request, 'manage_system')}, 'system')


PART_INITIAL = {
    'prompt': lambda d: {'template': str(d.get('prompt') or ''), 'note': ''},
    'wrapup': lambda d: {'prompt': d.get('wrapup_prompt') or '', 'max_turns': d.get('wrapup_max_turns') or 0},
    'timeout-wrapup': lambda d: {'prompt': d.get('task_timeout_wrapup_prompt') or '',
                                 'max_turns': d.get('task_timeout_wrapup_max_turns') or 0},
    'visibility': lambda d: d.get('visibility') or {'mcp': [], 'skill': []},
}


@member
def agent_part(request, key, part):
    need(request, MANAGE)
    if part not in svc.AGENT_PARTS:
        raise Http404('no such part')
    data, error = live(lambda: svc.agent(key))
    if data is None:
        raise Http404(error)
    back = reverse('console:agent', args=[key])
    return json_page(request, f'Agent {key}: {part}', back, PART_INITIAL[part](data['detail']),
                     lambda who, body: svc.save_agent_part(who, key, part, body), 'Saved.')


@member
def agent_reset(request, key, part):
    need(request, MANAGE)
    if part not in svc.AGENT_RESETS:
        raise Http404('no such part')
    return confirm_page(request, f'Reset the {part} of agent {key}', reverse('console:agent', args=[key]),
                        lambda who: svc.reset_agent_part(who, key, part), 'Reset to the default.')


@member
def trigger_edit(request, key, trigger_id=None):
    need(request, MANAGE)
    initial = {'enabled': False, 'interval_sec': 0, 'interval_message': '', 'on_finding': False,
               'finding_message': '', 'on_tool_call': False, 'tool_names': [], 'tool_call_message': ''}
    if trigger_id:
        data, error = live(lambda: svc.agent(key))
        initial = next((t for t in (data or {}).get('triggers') or [] if str(t.get('id')) == str(trigger_id)), None)
        if initial is None:
            raise Http404(error or 'no such trigger')
        initial = svc.editable(initial)
    return json_page(request, 'Edit a trigger' if trigger_id else 'Add a trigger', reverse('console:agent', args=[key]),
                     initial, lambda who, body: svc.save_trigger(who, key, body, trigger_id), 'Saved.',
                     intro='A trigger starts this agent by itself: on a schedule, a finding, a goal met, a task '
                           'timeout, a tool call or a new task. Its tool calls are still held for approval.')


@member
def trigger_delete(request, key, trigger_id):
    need(request, MANAGE)
    return confirm_page(request, f'Delete trigger {trigger_id}', reverse('console:agent', args=[key]),
                        lambda who: svc.delete_trigger(who, trigger_id), 'Deleted.', danger=True, submit='Delete')


# Skills upload, notification deliveries, sync and the shared browser.

class SkillUploadForm(forms.Form):
    file = forms.FileField(help_text='A skill archive.')
    overwrite = forms.BooleanField(required=False)


@member
def skill_upload(request):
    need(request, MANAGE)
    form = SkillUploadForm(request.POST or None, request.FILES or None)
    if request.method == 'POST' and form.is_valid():
        f = form.cleaned_data['file']
        if f.size > svc.MAX_UPLOAD:
            form.add_error('file', 'The file is too large.')
        else:
            return act(request, lambda who: svc.upload_skill(who, f.name, f.read(), form.cleaned_data['overwrite']),
                       'Uploaded the skill.', _back('skills'))
    return form_page(request, form, 'Upload a skill', subject='Console', back=_back('skills'), submit='Upload')


@member
def deliveries(request):
    need(request, VIEW)
    page = page_number(request)
    state = (request.GET.get('state') or '')[:20]
    r, error = live(lambda: svc.deliveries(page, state))
    rows = tidy((r or {}).get('deliveries') or [], 300)
    return render(request, 'console/system/deliveries.html', {
        'title': 'Notification deliveries', 'rows': rows, 'error': error, 'page': page, 'state': state,
        'more': len(rows) >= 50, 'can_manage': may(request, 'manage_system')}, 'system')


@member
@require_POST
def retry(request, delivery_id):
    need(request, MANAGE)
    return act(request, lambda who: svc.retry_delivery(who, delivery_id), 'Queued again.',
               reverse('console:deliveries'))


@member
def sync(request):
    need(request, VIEW)
    if request.method == 'POST':
        need(request, MANAGE)
        return act(request, svc.sync_now, 'Started a sync.', reverse('console:sync'))
    data, error = live(svc.sync_status)
    return render(request, 'console/system/sync.html', {
        'title': 'ScopeSentry sync', 'body': as_json(tidy(data or {}, 300)), 'error': error,
        'can_manage': may(request, 'manage_system')}, 'system')


@member
def sync_source(request):
    need(request, MANAGE)
    return json_page(request, 'ScopeSentry data source', reverse('console:sync'),
                     {'url': '', 'api_key': '', 'project_ids': []},
                     svc.sync_source, 'Saved.', intro='The API key is write-only: ARTEX never shows it again.')


@member
def browser(request):
    need(request, VIEW)
    data, error = live(svc.browser_status)
    return render(request, 'console/system/browser.html', {
        'title': 'Shared browser', 'body': as_json(tidy(data or {}, 300)), 'error': error}, 'system')
