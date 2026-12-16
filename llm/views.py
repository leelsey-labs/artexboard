# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The LLM page: ARTEX's profiles with their failover health, read live from ARTEX, and the forms that change
them. Nothing here is stored in the board's database."""

from django.contrib import messages
from django.http import Http404
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_POST

from artex.client import valid_id
from core.access import member, need
from core.pages import form_page
from core.text import line
from runs.views.common import FAILURES, actor, fail

from . import service
from .forms import ConfirmForm, PoolForm, ProfileForm

FAILOVER_NOTE = ('With failover on, ARTEX moves a task to the next profile when a provider fails or refuses on '
                 'safety or content grounds, so a refused request can reach another provider. Pin LLMs in a check '
                 'profile, and leave pinned failover off, to keep a check on the providers you chose.')
STATE_TONES = {'ok': 'green', 'degraded': 'amber', 'tripped': 'red'}
VIEW = ('llm.view_profile', 'llm.manage_llm')
MANAGE = 'llm.manage_llm'


def _rows(profiles, pool):
    """One row per profile, in the pool's chain order, with its breaker state."""
    health = {str(c.get('profile_id')): c for c in pool.get('chain') or [] if isinstance(c, dict)}
    order = {pid: i for i, pid in enumerate(health)}
    rows = []
    for p in profiles:
        pid = str(p.get('id') or '')
        pid = pid if valid_id(pid) else ''
        h = health.get(pid, {})
        state = str(h.get('state') or 'ok')
        rows.append({
            'id': pid, 'name': line(str(p.get('name') or ''), 100), 'format': line(str(p.get('format') or ''), 24),
            'model': line(str(p.get('model') or ''), 120), 'base_url': line(str(p.get('base_url') or ''), 200),
            'key': line(str(p.get('api_key_hint') or ''), 12), 'proxy': bool(p.get('proxy_set')),
            'active': bool(p.get('is_default')), 'priority': p.get('priority') if isinstance(p.get('priority'), int)
            else 0, 'excluded': bool(p.get('pool_exclude')), 'state': line(state, 16),
            'tone': STATE_TONES.get(state, 'quiet'), 'fails': h.get('fails') if isinstance(h.get('fails'), int) else 0,
            'error': line(str(h.get('last_error') or ''), 300), 'last_at': h.get('last_at') or '',
        })
    rows.sort(key=lambda r: order.get(r['id'], len(order)))
    return rows


def _back():
    return reverse('llm:list')


@member
def overview(request):
    need(request, *VIEW)
    error, profiles, pool = '', [], {}
    try:
        profiles, pool = service.overview()
    except FAILURES as exc:
        error = line(str(exc), 300)
    return TemplateResponse(request, 'llm/overview.html', {
        'title': 'LLM profiles', 'error': error, 'rows': _rows(profiles, pool), 'pool_on': bool(pool.get('enabled')),
        'bind_fallback': bool(pool.get('bind_fallback')), 'failover_note': FAILOVER_NOTE,
        'can_manage': request.user.has_perm(MANAGE)})


@member
@sensitive_post_parameters('api_key')
@sensitive_variables()
def edit(request, pid=None):
    need(request, MANAGE)
    current = {}
    if pid:
        try:
            current = service.find(service.connect(), pid)
        except FAILURES as exc:
            fail(request, exc)
            return redirect(_back())
    form = ProfileForm(request.POST if request.method == 'POST' else None,
                       initial=ProfileForm.initial_from(current) if current else None)
    if form.is_valid():
        fields = form.profile_fields()
        try:
            service.save(actor(request), pid, fields, form.cleaned_data['api_key'])
            messages.success(request, f'Saved LLM profile {fields["name"]}.')
            return redirect(_back())
        except FAILURES as exc:
            form.add_error(None, line(str(exc), 512))
    facts = []
    if current:
        facts = [('ARTEX id', pid), ('Stored key', current.get('api_key_hint') or 'none'),
                 ('Proxy', 'set in ARTEX' if current.get('proxy_set') else 'none'),
                 ('Active', 'yes' if current.get('is_default') else 'no')]
    title = f'Change LLM profile {line(str(current.get("name") or pid), 100)}' if pid else 'Add LLM profile'
    return form_page(request, form, title, subject='LLM profiles', back=_back(), submit='Save profile', facts=facts,
                     intro='Proxies, custom headers, prices and retry overrides are set in ARTEX itself; saving '
                           'here keeps them as they are.')


@member
def remove(request, pid):
    need(request, MANAGE)
    if request.method == 'POST':
        try:
            service.delete(actor(request), pid)
            messages.success(request, f'Deleted LLM profile {pid}.')
        except FAILURES as exc:
            fail(request, exc)
        return redirect(_back())
    try:
        p = service.find(service.connect(), pid)
    except FAILURES as exc:
        fail(request, exc)
        return redirect(_back())
    name = line(str(p.get('name') or ''), 100)
    return form_page(request, ConfirmForm(), f'Delete LLM profile {name}', subject='LLM profiles', back=_back(),
                     submit='Delete profile', danger=True,
                     facts=[('Model', line(str(p.get('model') or ''), 120)), ('Format', line(str(p.get('format') or ''), 24))],
                     intro='ARTEX deletes the profile and its encrypted key. Check profiles that pin it by name will '
                           'fail to start until you change them. The active profile cannot be deleted.')


@member
@require_POST
def action(request, pid, action):
    need(request, MANAGE)
    try:
        if action == 'activate':
            service.activate(actor(request), pid)
            messages.success(request, f'LLM profile {pid} is now active: tasks without pinned LLMs use it.')
        elif action == 'reset':
            service.reset(actor(request), pid)
            messages.success(request, f'Cleared the failure count of LLM profile {pid}.')
        elif action == 'test':
            r = service.test(actor(request), pid)
            latency = r.get('latency_ms') if isinstance(r.get('latency_ms'), int) else '?'
            messages.success(request, f'LLM profile {pid} answered with {line(str(r.get("model") or ""), 120)} '
                                      f'in {latency} ms.')
        else:
            raise Http404('no such action')
    except FAILURES as exc:
        fail(request, exc)
    return redirect(_back())


@member
@require_POST
def pool(request):
    need(request, MANAGE)
    form = PoolForm(request.POST)
    if form.is_valid():
        d = form.cleaned_data
        try:
            service.set_pool(actor(request), d['enabled'], d['bind_fallback'])
            messages.success(request, f'Failover is {"on" if d["enabled"] else "off"}.')
        except FAILURES as exc:
            fail(request, exc)
    return redirect(_back())
