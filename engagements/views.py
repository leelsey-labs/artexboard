# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Engagements: who authorised what, when, and the runs made under each. Every change is audited."""

from django.contrib import messages
from django.db.models import Count, Q
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from audit.log import Log
from core.access import member, need
from core.pages import Filters, paginate
from core.text import line
from runs.models import Finding, Run
from runs.views.common import FAILURES, OutcomeNotLogged, actor, fail, pretty

from . import storage
from .forms import EngagementForm
from .models import Engagement
from .policy import window_problem
from .trend import trend

VIEW = 'engagements.view_engagement'


def _detail(e):
    return {'name': e.name, 'client': e.client, 'starts_at': e.starts_at, 'ends_at': e.ends_at,
            'scope': len(e.scope), 'exclusions': len(e.exclusions), 'authorisation': e.authorisation_sha256,
            'closed': e.closed}


def _status(e, now):
    problem = window_problem(e, now)
    if e.closed:
        return 'closed', 'quiet', problem
    if not problem and e.authorisation_sha256 and e.scope:
        return 'open', 'green', ''
    if not problem:
        problem = 'no signed authorisation on file' if not e.authorisation_sha256 else 'no scope'
    return 'cannot run', 'amber', problem


@member
def engagement_list(request):
    need(request, VIEW)
    filters = Filters(request.GET)
    qs = Engagement.objects.all()
    if q := filters.get('q'):
        qs = qs.filter(Q(slug__icontains=q) | Q(name__icontains=q) | Q(client__icontains=q))
    page = paginate(request, qs)
    counts = dict(Run.objects.filter(engagement__in=[e.slug for e in page]).values_list('engagement').annotate(
        n=Count('id')))
    now = timezone.now()
    rows = [{'e': e, 'runs': counts.get(e.slug, 0), 'status': _status(e, now)} for e in page]
    return TemplateResponse(request, 'engagements/list.html', {
        'title': 'Engagements', 'filters': filters, 'clear_url': reverse('engagements:list'), 'page': page,
        'rows': rows, 'can_add': request.user.has_perm('engagements.add_engagement')})


@member
def detail(request, pk):
    need(request, VIEW)
    e = get_object_or_404(Engagement, pk=pk)
    runs = Run.objects.filter(engagement=e.slug).select_related('profile').order_by('-created_at')
    findings = Finding.objects.filter(run__engagement=e.slug, exclude=False)
    severities = {s: findings.filter(data__severity=s).count() for s in ('critical', 'high', 'medium', 'low')}
    label, tone, problem = _status(e, timezone.now())
    return TemplateResponse(request, 'engagements/detail.html', {
        'title': e.name, 'e': e, 'status': label, 'tone': tone, 'problem': problem, 'runs': runs[:25],
        'run_count': runs.count(), 'severities': severities, 'scope': pretty(e.scope),
        'exclusions': pretty(e.exclusions), 'can_change': request.user.has_perm('engagements.change_engagement'),
        'trend': trend(e.slug)})


def _save(request, form, action):
    e = form.save(commit=False)
    upload = form.cleaned_data.get('authorisation')
    try:
        if upload:
            e.authorisation_sha256 = storage.save(upload)
            e.authorisation_name = line(upload.name, 200)
        e.updated_by = actor(request)
        Log(actor(request)).do(action, e.slug, _detail(e), e.save)
    except OutcomeNotLogged as exc:
        fail(request, exc)
    except FAILURES as exc:
        fail(request, exc)
        return None
    return e


@member
def edit(request, pk=None):
    e = get_object_or_404(Engagement, pk=pk) if pk else None
    need(request, 'engagements.change_engagement' if e else 'engagements.add_engagement')
    form = EngagementForm(request.POST or None, request.FILES or None, instance=e)
    if request.method == 'POST' and form.is_valid():
        saved = _save(request, form, 'engagement.change' if e else 'engagement.create')
        if saved:
            messages.success(request, f'Saved engagement {saved}.')
            return redirect('engagements:detail', saved.pk)
    back = reverse('engagements:detail', args=[e.pk]) if e else reverse('engagements:list')
    return TemplateResponse(request, 'engagements/form.html', {
        'title': f'Change {e}' if e else 'Add an engagement', 'form': form, 'back': back, 'e': e})


@member
@require_POST
def close(request, pk, closed):
    need(request, 'engagements.change_engagement')
    e = get_object_or_404(Engagement, pk=pk)
    e.closed, e.updated_by = bool(closed), actor(request)
    try:
        Log(actor(request)).do('engagement.close' if closed else 'engagement.reopen', e.slug, None, e.save)
        messages.success(request, f'Engagement {e} is {"closed: its runs are paused" if closed else "open again"}.')
    except FAILURES as exc:
        fail(request, exc)
    return redirect('engagements:detail', e.pk)


@member
def authorisation(request, pk):
    need(request, VIEW)
    e = get_object_or_404(Engagement, pk=pk)
    if not e.authorisation_sha256:
        raise Http404('No authorisation on file.')
    try:
        data = storage.read(e.authorisation_sha256)
    except ValueError as exc:
        raise Http404(str(exc)) from None
    response = HttpResponse(data, content_type='application/octet-stream')
    name = ''.join(ch for ch in e.authorisation_name if ch.isalnum() or ch in '._-') or 'authorisation'
    response['Content-Disposition'] = f'attachment; filename="{e.slug}-{name}"'
    response['Content-Security-Policy'] = "default-src 'none'; sandbox"
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'no-store'
    return response
