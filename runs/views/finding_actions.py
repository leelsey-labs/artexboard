# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""A finding's requests to ARTEX: retest, dig deeper, change how ARTEX records it, and its lineage."""

from django import forms
from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.views.decorators.http import require_POST

from core.access import member
from core.pages import form_page
from core.text import line

from ..models import Finding
from ..services import findings as svc
from .common import FAILURES, actor, fail, need

CHOICE = [('', 'unchanged')]


class RetestForm(forms.Form):
    notes = forms.CharField(required=False, max_length=svc.MAX_TEXT, widget=forms.Textarea(attrs={'rows': 4}),
                            help_text='What the retester should check, such as the fix that was deployed.')


class DeepenForm(forms.Form):
    description = forms.CharField(max_length=svc.MAX_TEXT, widget=forms.Textarea(attrs={'rows': 5}),
                                  help_text='What to look into further. It becomes a high-priority intent.')


class ChangeForm(forms.Form):
    status = forms.ChoiceField(required=False, choices=CHOICE + [(s, s.replace('_', ' ')) for s in svc.STATUSES])
    report_state = forms.ChoiceField(required=False, choices=CHOICE + [(s, s) for s in svc.REPORT_STATES])
    severity = forms.ChoiceField(required=False, choices=CHOICE + [(s, s) for s in svc.SEVERITIES])
    name = forms.CharField(required=False, max_length=300)
    vulnclass = forms.CharField(required=False, max_length=200, label='Class')


class BulkForm(forms.Form):
    status = forms.ChoiceField(choices=[(s, s.replace('_', ' ')) for s in svc.STATUSES])
    pk = forms.TypedMultipleChoiceField(coerce=int)

    def __init__(self, data):
        super().__init__(data)
        self.fields['pk'].choices = [(v, v) for v in data.getlist('pk') if v.isdigit()]


def _finding(pk):
    return get_object_or_404(Finding.objects.select_related('run'), pk=pk)


def _facts(f):
    d = f.data or {}
    return [('Finding', f'{f.finding_id} {line(d.get("name") or d.get("vulnclass") or "", 120)}'.strip()),
            ('Run', f.run.key), ('Engagement', f.run.engagement), ('Status in ARTEX', d.get('status') or '–')]


def _page(request, f, form, title, submit, intro, apply, done):
    if request.method == 'POST' and form.is_valid():
        try:
            result = apply(form.cleaned_data)
            messages.success(request, done(result))
            return redirect('runs:finding', f.pk)
        except FAILURES as exc:
            fail(request, exc)
    return form_page(request, form, title, subject=f'Finding {f.finding_id}',
                     back=reverse('runs:finding', args=[f.pk]), submit=submit, facts=_facts(f), intro=intro)


@member
def retest(request, pk):
    need(request, 'act_finding')
    f = _finding(pk)

    def done(r):
        rt = r.get('retest') or {}
        verb = 'Started' if r.get('created') else 'A retest was already running:'
        return f'{verb} retest {line(str(rt.get("id") or ""), 20)} ({line(str(rt.get("status") or ""), 20)}). Its ' \
               'verdict arrives with the next sync.'
    return _page(request, f, RetestForm(request.POST or None), 'Retest a finding', 'Start retest',
                 "ARTEX's retester tries the finding again against the target, through the same approvals as any "
                 'other tool call.', lambda d: svc.retest(actor(request), f, d['notes']), done)


@member
def deepen(request, pk):
    need(request, 'act_finding')
    f = _finding(pk)
    return _page(request, f, DeepenForm(request.POST or None), 'Dig deeper into a finding', 'Ask ARTEX',
                 'ARTEX adds a high-priority intent with this description and resumes or queues the task the finding '
                 'came from. That task tests the target again.',
                 lambda d: svc.deepen(actor(request), f, d['description']),
                 lambda r: f'ARTEX added intent {line(str(r.get("intent_id") or ""), 20)} to task '
                           f'{line(str(r.get("task_id") or ""), 20)} ({line(str(r.get("state") or ""), 20)}).')


@member
def change(request, pk):
    need(request, 'act_finding')
    f = _finding(pk)
    return _page(request, f, ChangeForm(request.POST or None), 'Change a finding in ARTEX', 'Save in ARTEX',
                 "This changes ARTEX's own record, which its notifications and reports follow. The board's copy "
                 'follows at the next sync; triage here (CVSS, classes, exclusion) stays separate.',
                 lambda d: svc.change(actor(request), f, **d), lambda r: 'Saved in ARTEX; the board shows it after '
                                                                         'the next sync.')


@member
@require_POST
def bulk(request):
    need(request, 'act_finding')
    form = BulkForm(request.POST)
    back = reverse('runs:findings')
    if not form.is_valid():
        fail(request, 'choose findings and a status')
        return redirect(back)
    found = list(Finding.objects.select_related('run').filter(pk__in=form.cleaned_data['pk']))
    try:
        svc.bulk_status(actor(request), found, form.cleaned_data['status'])
        messages.success(request, f'Set {len(found)} finding(s) to {form.cleaned_data["status"]} in ARTEX.')
    except FAILURES as exc:
        fail(request, exc)
    return redirect(back)


@member
def lineage(request, pk):
    need(request, 'view_finding')
    f = _finding(pk)
    graph, error = {}, ''
    try:
        graph = svc.lineage(f)
    except FAILURES as exc:
        error = line(str(exc), 300)
    nodes = []
    for n in graph.get('nodes') or []:
        if isinstance(n, dict):
            nodes.append({'id': line(str(n.get('id') or ''), 20), 'type': line(str(n.get('type') or ''), 40),
                          'state': line(str(n.get('state') or ''), 30), 'origin': line(str(n.get('origin') or ''), 30),
                          'ts': line(str(n.get('ts') or ''), 40), 'payload': line(str(n.get('payload') or ''), 400)})
    edges = [{'src': line(str(e.get('src') or ''), 20), 'dst': line(str(e.get('dst') or ''), 20),
              'rel': line(str(e.get('rel') or ''), 40)} for e in graph.get('edges') or [] if isinstance(e, dict)]
    return TemplateResponse(request, 'runs/finding_lineage.html', {
        'title': f'Lineage of finding {f.finding_id}', 'f': f, 'nodes': nodes, 'edges': edges, 'error': error})
