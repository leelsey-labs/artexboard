# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Schedules. A schedule starts runs under the daemon's actor, so changing one needs the same right as starting a
run, and every change is audited under the person who made it."""

import datetime as dt

from django import forms
from django.contrib import messages
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.views.decorators.http import require_POST

from audit.log import Log, OutcomeNotLogged
from core.access import member, need
from core.pages import Filters, form_page, paginate
from runs.views.common import FAILURES, fail

from .cron import parse_cron
from .models import Schedule
from .schedule import location


class ScheduleForm(forms.ModelForm):
    class Meta:
        model = Schedule
        fields = ('slug', 'profile', 'cron', 'timezone', 'enabled', 'base_url', 'hosts', 'root_domain', 'engagement')
        labels = {'base_url': 'Base URL'}
        help_texts = {'hosts': 'A JSON list, such as ["app.example.test"]; empty uses the base URL host.'}


class ScheduleFilters(Filters):
    enabled = forms.ChoiceField(required=False, label='Status',
                                choices=[('', 'Enabled or not'), ('yes', 'Enabled'), ('no', 'Disabled')])


def _next(s):
    if not s.enabled:
        return None, ''
    try:
        return parse_cron(s.cron).next(dt.datetime.now(location(s))), ''
    except ValueError:
        return None, 'invalid'


def _may_change(user):
    return user.has_perm('runs.start_run')


@member
def schedule_list(request):
    need(request, 'scheduler.view_schedule')
    filters = ScheduleFilters(request.GET)
    qs = Schedule.objects.select_related('profile')
    if q := filters.get('q'):
        qs = qs.filter(Q(slug__icontains=q) | Q(engagement__icontains=q) | Q(base_url__icontains=q))
    if filters.get('enabled'):
        qs = qs.filter(enabled=filters.get('enabled') == 'yes')
    page = paginate(request, qs)
    rows = []
    for s in page:
        nxt, problem = _next(s)
        rows.append({'s': s, 'next': nxt, 'problem': problem})
    user = request.user
    return TemplateResponse(request, 'scheduler/schedule_list.html', {
        'title': 'Schedules', 'filters': filters, 'clear_url': reverse('scheduler:list'), 'page': page, 'rows': rows,
        'can_add': user.has_perm('scheduler.add_schedule') and _may_change(user),
        'can_change': user.has_perm('scheduler.change_schedule') and _may_change(user)})


def _detail(s):
    return {'profile': str(s.profile), 'cron': s.cron, 'timezone': s.timezone, 'enabled': s.enabled,
            'base_url': s.base_url, 'hosts': s.hosts, 'root_domain': s.root_domain, 'engagement': s.engagement}


def _audited(request, action, s, fn):
    """Run fn with its audit record. False when it did not happen; a done change whose outcome could not be
    recorded is True, with a warning."""
    try:
        Log(request.user.get_username()).do(action, s.slug, _detail(s), fn)
    except OutcomeNotLogged as exc:
        fail(request, exc)
    except FAILURES as exc:
        fail(request, exc)
        return False
    return True


@member
def edit(request, pk=None):
    s = get_object_or_404(Schedule.objects.select_related('profile'), pk=pk) if pk else None
    need(request, 'scheduler.change_schedule' if s else 'scheduler.add_schedule')
    if not _may_change(request.user):
        need(request, 'runs.start_run')
    form = ScheduleForm(request.POST or None, instance=s)
    if request.method == 'POST' and form.is_valid():
        obj = form.save(commit=False)
        if _audited(request, 'schedule.change' if s else 'schedule.create', obj, obj.save):
            messages.success(request, f'Saved schedule {obj.slug}.')
            return redirect('scheduler:list')
    facts = []
    if s:
        nxt, problem = _next(s)
        facts = [('Last slot', s.last_slot or 'none yet'), ('Last run', s.last_run or 'none yet'),
                 ('Skipped slots', s.skipped), ('Next run', problem or nxt or 'disabled')]
    return form_page(request, form, f'Change schedule {s.slug}' if s else 'Add a schedule', subject='Schedules',
                     back=reverse('scheduler:list'), submit='Save schedule', facts=facts,
                     intro='The daemon starts a run of the profile at each slot, as its own actor. A slot that '
                           'comes while the last run is still going is skipped.')


@member
@require_POST
def delete(request, pk):
    need(request, 'scheduler.delete_schedule')
    need(request, 'runs.start_run')
    s = get_object_or_404(Schedule.objects.select_related('profile'), pk=pk)
    if _audited(request, 'schedule.delete', s, s.delete):
        messages.success(request, f'Deleted schedule {s.slug}.')
    return redirect('scheduler:list')
