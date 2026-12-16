# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""A run's credentials, coverage and token budget. Credentials and coverage live in ARTEX and are read live; a
password goes straight to ARTEX and is never kept, logged or audited here."""

import json

from django import forms
from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_POST

from console.services import task as svc
from core.access import member
from core.pages import form_page
from core.text import line

from ..models import Run
from ..services import budget
from .common import FAILURES, actor, fail, need


class CredentialForm(forms.Form):
    domain = forms.CharField(max_length=253, help_text='The site the login is for, such as app.example.test.')
    username = forms.CharField(max_length=svc.MAX_FIELD)
    password = forms.CharField(required=False, max_length=svc.MAX_PASSWORD, strip=False,
                               widget=forms.PasswordInput(attrs={'autocomplete': 'new-password'}),
                               help_text='Leave empty for the agent to make one up when it registers. ARTEX keeps it '
                                         'encrypted; the board never stores it.')
    note = forms.CharField(required=False, max_length=svc.MAX_FIELD)


class WaiveForm(forms.Form):
    reason = forms.CharField(max_length=svc.MAX_FIELD, widget=forms.Textarea(attrs={'rows': 2}))
    cells = forms.CharField(widget=forms.HiddenInput, required=False)


class BudgetForm(forms.Form):
    tokens = forms.IntegerField(min_value=1, max_value=budget.MAX_ADD)


def _run(pk):
    run = get_object_or_404(Run.objects.select_related('profile'), pk=pk)
    if not run.task_id:
        raise_no_task(run)
    return run


def raise_no_task(run):
    from django.http import Http404
    raise Http404(f'run {run.key} has no ARTEX task yet')


def _back(run):
    return reverse('runs:detail', args=[run.pk])


@member
@sensitive_post_parameters('password')
@sensitive_variables()
def credentials(request, pk):
    need(request, 'view_run')
    run = _run(pk)
    can = request.user.has_perm('runs.control_run')
    form = CredentialForm(request.POST or None)
    if request.method == 'POST':
        need(request, 'control_run')
        if form.is_valid():
            d = form.cleaned_data
            try:
                svc.add_credential(actor(request), run.task_id, d['domain'], d['username'], d['password'], d['note'])
                messages.success(request, f'Saved the login for {d["username"]} at {d["domain"]} in ARTEX.')
                return redirect('runs:credentials', run.pk)
            except FAILURES as exc:
                form.add_error(None, line(str(exc), 300))
    rows, error = [], ''
    try:
        rows = [{'id': line(str(r.get('id') or ''), 20), 'domain': line(str(r.get('domain') or ''), 253),
                 'username': line(str(r.get('username') or ''), 200), 'set': bool(r.get('password')),
                 'source': line(str(r.get('source') or ''), 20), 'note': line(str(r.get('note') or ''), 300),
                 'updated': r.get('updated_at') or ''} for r in svc.credentials(run.task_id) if isinstance(r, dict)]
    except FAILURES as exc:
        error = line(str(exc), 300)
    return TemplateResponse(request, 'runs/credentials.html', {
        'title': f'Logins for run {run.key}', 'run': run, 'rows': rows, 'error': error,
        'form': form if can else None, 'can': can})


@member
@require_POST
def delete_credential(request, pk, cid):
    need(request, 'control_run')
    run = _run(pk)
    try:
        svc.delete_credential(actor(request), run.task_id, cid)
        messages.success(request, 'Deleted the login in ARTEX.')
    except FAILURES as exc:
        fail(request, exc)
    return redirect('runs:credentials', run.pk)


def _cell_rows(report):
    rows = []
    for c in (report or {}).get('top_uncovered') or []:
        if not isinstance(c, dict):
            continue
        key = {k: str(c.get(k) or '') for k in svc.CELL_KEYS if c.get(k)}
        rows.append({'key': json.dumps(key, sort_keys=True), 'state': line(str(c.get('state') or ''), 30),
                     **{k: line(str(c.get(k) or ''), 200) for k in svc.CELL_KEYS},
                     'device': bool(c.get('requires_device')), 'waived': line(str(c.get('waiver_reason') or ''), 200)})
    return rows


@member
def coverage(request, pk):
    need(request, 'view_run')
    run = _run(pk)
    cov = report = {}
    error = ''
    try:
        cov = svc.coverage(run.task_id)
        if cov.get('enabled'):
            report = svc.frontier(run.task_id)
    except FAILURES as exc:
        error = line(str(exc), 300)
    by_type = [{'type': line(str(t.get('type') or ''), 40), 'total': t.get('total'), 'tested': t.get('tested')}
               for t in cov.get('by_type') or [] if isinstance(t, dict)]
    gaps = [{k: line(str(g.get(k) or ''), 200) for k in ('kind', 'surface', 'risk_area', 'vector')}
            for g in cov.get('gaps') or [] if isinstance(g, dict)]
    return TemplateResponse(request, 'runs/coverage.html', {
        'title': f'Coverage of run {run.key}', 'run': run, 'error': error, 'summary': svc.summary(cov),
        'by_type': by_type, 'gaps': gaps[:200], 'cells': _cell_rows(report),
        'counts': {line(str(k), 30): v for k, v in (report.get('counts_by_state') or {}).items()},
        'form': WaiveForm() if request.user.has_perm('runs.control_run') else None})


@member
@require_POST
def waive(request, pk):
    need(request, 'control_run')
    run = _run(pk)
    form = WaiveForm(request.POST)
    picked = request.POST.getlist('cell')
    try:
        if not form.is_valid():
            raise ValueError('a reason is required')
        cells = [json.loads(c) for c in picked[:200]]
        r = svc.waive(actor(request), run.task_id, cells, form.cleaned_data['reason'])
        messages.success(request, f'ARTEX waived {r.get("waived", 0)} coverage cell(s).')
    except (*FAILURES, ValueError) as exc:
        fail(request, exc)
    return redirect('runs:coverage', run.pk)


@member
def add_budget(request, pk):
    need(request, 'control_run')
    run = get_object_or_404(Run.objects.select_related('profile'), pk=pk)
    form = BudgetForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        try:
            budget.add(actor(request), run, form.cleaned_data['tokens'])
            messages.success(request, f'Raised the token budget of run {run.key}.')
            return redirect(_back(run))
        except FAILURES as exc:
            fail(request, exc)
    return form_page(request, form, 'Raise the token budget', subject=f'Run {run.key}', back=_back(run),
                     submit='Raise budget', facts=[('Budget', f'{budget.budget(run):,} tokens'),
                                                   ('Used', f'{budget.used(run):,} tokens')],
                     intro='A pause for the old budget no longer applies; resume the task afterwards if it was paused.')
