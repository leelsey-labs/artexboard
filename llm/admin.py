# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The LLM page: ARTEX's profiles with their failover health, read live from ARTEX, and the forms that change
them. Nothing here is stored in the board's database."""

from django.contrib import admin, messages
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponseNotAllowed
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import path, reverse
from django.utils.decorators import method_decorator
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables

from artex.client import valid_id
from core.text import line
from runs.admin.common import FAILURES, actor, fail, form_page

from . import service
from .forms import ConfirmForm, PoolForm, ProfileForm
from .models import Profile

FAILOVER_NOTE = ('With failover on, ARTEX moves a task to the next profile when a provider fails or refuses on '
                 'safety or content grounds, so a refused request can reach another provider. Pin LLMs in a check '
                 'profile, and leave pinned failover off, to keep a check on the providers you chose.')
STATE_TONES = {'ok': 'green', 'degraded': 'amber', 'tripped': 'red'}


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


@admin.register(Profile)
class ProfileAdmin(admin.ModelAdmin):
    def has_view_permission(self, request, obj=None):
        return request.user.has_perm('llm.view_profile') or self.has_change_permission(request)

    def has_add_permission(self, request):
        return self.has_change_permission(request)

    def has_change_permission(self, request, obj=None):
        return request.user.has_perm('llm.manage_llm')

    def has_delete_permission(self, request, obj=None):
        return False

    def get_urls(self):
        view = self.admin_site.admin_view
        return [
            path('', view(self.changelist_view), name='llm_profile_changelist'),
            path('add/', view(self.edit_view), name='llm_profile_add'),
            path('pool/', view(self.pool_view), name='llm_profile_pool'),
            path('<int:pid>/change/', view(self.edit_view), name='llm_profile_change'),
            path('<int:pid>/delete/', view(self.remove_view), name='llm_profile_delete'),
            path('<int:pid>/do/<str:action>/', view(self.action_view), name='llm_profile_action'),
        ]

    def _need(self, request, manage=True):
        if not (self.has_change_permission(request) if manage else self.has_view_permission(request)):
            raise PermissionDenied

    def _back(self):
        return reverse('admin:llm_profile_changelist')

    def changelist_view(self, request, extra_context=None):
        self._need(request, manage=False)
        error, profiles, pool = '', [], {}
        try:
            profiles, pool = service.overview()
        except FAILURES as exc:
            error = line(str(exc), 300)
        ctx = {
            **self.admin_site.each_context(request), 'title': 'LLM profiles', 'error': error,
            'rows': _rows(profiles, pool), 'pool_on': bool(pool.get('enabled')),
            'bind_fallback': bool(pool.get('bind_fallback')), 'failover_note': FAILOVER_NOTE,
            'can_manage': self.has_change_permission(request), 'opts': self.model._meta,
        }
        return TemplateResponse(request, 'admin/llm/overview.html', ctx)

    @method_decorator(sensitive_post_parameters('api_key'))
    @method_decorator(sensitive_variables())
    def edit_view(self, request, pid=None):
        self._need(request)
        current = {}
        if pid:
            try:
                current = service.find(service.connect(), pid)
            except FAILURES as exc:
                fail(request, exc)
                return redirect(self._back())
        form = ProfileForm(request.POST if request.method == 'POST' else None,
                           initial=ProfileForm.initial_from(current) if current else None)
        if form.is_valid():
            fields = form.profile_fields()
            try:
                service.save(actor(request), pid, fields, form.cleaned_data['api_key'])
                messages.success(request, f'Saved LLM profile {fields["name"]}.')
                return redirect(self._back())
            except FAILURES as exc:
                form.add_error(None, line(str(exc), 512))
        facts = []
        if current:
            facts = [('ARTEX id', pid), ('Stored key', current.get('api_key_hint') or 'none'),
                     ('Proxy', 'set in ARTEX' if current.get('proxy_set') else 'none'),
                     ('Active', 'yes' if current.get('is_default') else 'no')]
        title = f'Change LLM profile {line(str(current.get("name") or pid), 100)}' if pid else 'Add LLM profile'
        intro = ('Proxies, custom headers, prices and retry overrides are set in ARTEX itself; saving here keeps '
                 'them as they are.')
        return form_page(request, self.admin_site, form, title, subject='LLM profiles', back=self._back(),
                         intro=intro, submit='Save profile', facts=facts)

    def remove_view(self, request, pid):
        self._need(request)
        if request.method == 'POST':
            try:
                service.delete(actor(request), pid)
                messages.success(request, f'Deleted LLM profile {pid}.')
            except FAILURES as exc:
                fail(request, exc)
            return redirect(self._back())
        try:
            p = service.find(service.connect(), pid)
        except FAILURES as exc:
            fail(request, exc)
            return redirect(self._back())
        name = line(str(p.get('name') or ''), 100)
        intro = ('ARTEX deletes the profile and its encrypted key. Check profiles that pin it by name will fail to '
                 'start until you change them. The active profile cannot be deleted.')
        return form_page(request, self.admin_site, ConfirmForm(), f'Delete LLM profile {name}',
                         subject='LLM profiles', back=self._back(), intro=intro, submit='Delete profile',
                         danger=True, facts=[('Model', line(str(p.get('model') or ''), 120)),
                                             ('Format', line(str(p.get('format') or ''), 24))])

    def action_view(self, request, pid, action):
        if request.method != 'POST':
            return HttpResponseNotAllowed(['POST'])
        self._need(request)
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
        return redirect(self._back())

    def pool_view(self, request):
        if request.method != 'POST':
            return HttpResponseNotAllowed(['POST'])
        self._need(request)
        form = PoolForm(request.POST)
        if form.is_valid():
            d = form.cleaned_data
            try:
                service.set_pool(actor(request), d['enabled'], d['bind_fallback'])
                messages.success(request, f'Failover is {"on" if d["enabled"] else "off"}.')
            except FAILURES as exc:
                fail(request, exc)
        return redirect(self._back())
