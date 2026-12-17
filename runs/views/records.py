# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Questions the agents asked and the findings they reported. Both mirror ARTEX: they change only through
audited services, and are never deleted here."""

from django import forms
from django.contrib import messages
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.utils import timezone

from core import ui
from core.access import member
from core.pages import Filters, form_page, paginate
from core.text import clean, line

from .. import services
from ..forms import AnswerForm, TriageForm
from ..models import Finding, Question, Run
from ..overview import question_text
from ..services.findings import STATUSES
from .common import FAILURES, MAX_SHOWN, actor, fail, need, pretty


def _engagements():
    return [('', 'Any engagement'), *((e, e) for e in
                                      Run.objects.order_by('engagement').values_list('engagement', flat=True).distinct())]


class QuestionFilters(Filters):
    state = forms.ChoiceField(required=False, choices=[('', 'Any state'), ('waiting', 'Waiting for an answer'),
                                                       ('answered', 'Answered'), ('moved', 'Moved on')])
    engagement = forms.ChoiceField(required=False)

    def __init__(self, data=None):
        super().__init__(data)
        self.fields['engagement'].choices = _engagements()


@member
def question_list(request):
    need(request, 'view_question')
    filters = QuestionFilters(request.GET)
    qs = Question.objects.select_related('run').order_by('-run__created_at', '-seq')
    if q := filters.get('q'):
        qs = qs.filter(Q(run__key__icontains=q) | Q(intent_id=q) | Q(text__icontains=q))
    qs = {'waiting': qs.filter(answered=False, resumed=False), 'answered': qs.filter(answered=True),
          'moved': qs.filter(answered=False, resumed=True)}.get(filters.get('state'), qs)
    if filters.get('engagement'):
        qs = qs.filter(run__engagement=filters.get('engagement'))
    page = paginate(request, qs)
    return TemplateResponse(request, 'runs/question_list.html', {
        'title': 'Questions', 'filters': filters, 'clear_url': reverse('runs:questions'), 'page': page,
        'rows': [{'q': x, 'text': question_text(x.text, 200)} for x in page],
        'can_answer': request.user.has_perm('runs.answer_question')})


@member
def answer(request, pk):
    need(request, 'answer_question')
    q = get_object_or_404(Question.objects.select_related('run'), pk=pk)
    form = AnswerForm(request.POST or None)
    if request.method == 'POST' and not q.open:
        fail(request, 'this question is no longer open; it was answered or the agent moved on')
    elif request.method == 'POST' and form.is_valid():
        try:
            services.answer(actor(request), q.run.key, q.intent_id, form.cleaned_data['message'], seq=q.seq)
            messages.success(request, f'Sent your answer to intent {q.intent_id} of run {q.run.key}.')
            return redirect('runs:detail', q.run.pk)
        except FAILURES as exc:
            fail(request, exc)
    return form_page(request, form, 'Answer a question', subject=f'Run {q.run.key}',
                     back=reverse('runs:detail', args=[q.run.pk]),
                     quote=question_text(q.text, MAX_SHOWN), quote_label='The agent asked', submit='Send answer',
                     facts=[('Run', q.run.key), ('Engagement', q.run.engagement), ('Intent', q.intent_id)],
                     intro='An agent wrote this question from what the target returned. Check that it is '
                           'reasonable before sending anything secret.')


class FindingFilters(Filters):
    severity = forms.ChoiceField(required=False, choices=[('', 'Any severity'), *((s, s) for s in ui.SEVERITIES)])
    excluded = forms.ChoiceField(required=False, label='Reports', choices=[('', 'Included or excluded'),
                                                                          ('no', 'Included'), ('yes', 'Excluded')])
    engagement = forms.ChoiceField(required=False)

    def __init__(self, data=None):
        super().__init__(data)
        self.fields['engagement'].choices = _engagements()


def _latest(f):
    return max(f.evidence.all(), key=lambda e: (e.fetched_at, e.id), default=None)


@member
def finding_list(request):
    need(request, 'view_finding')
    filters = FindingFilters(request.GET)
    qs = Finding.objects.select_related('run').prefetch_related('evidence').order_by('-run__created_at', 'finding_id')
    if q := filters.get('q'):
        qs = qs.filter(Q(finding_id=q) | Q(run__key__icontains=q) | Q(fingerprint=q) | Q(data__name__icontains=q))
    if filters.get('severity'):
        qs = qs.filter(data__severity__iexact=filters.get('severity'))
    if filters.get('excluded'):
        qs = qs.filter(exclude=filters.get('excluded') == 'yes')
    if filters.get('engagement'):
        qs = qs.filter(run__engagement=filters.get('engagement'))
    page = paginate(request, qs)
    rows = []
    for f in page:
        d = f.data or {}
        ev = _latest(f)
        rows.append({'f': f, 'sev': d.get('severity'), 'verification': d.get('verification_status'),
                     'evidence': ev.verify if ev else '', 'classes': ', '.join([*f.cwe, *f.owasp]),
                     'status': line(str(d.get('status') or ''), 30),
                     'name': line(d.get('name') or d.get('vulnclass') or f'finding {f.finding_id}', 120)})
    return TemplateResponse(request, 'runs/finding_list.html', {
        'title': 'Findings', 'filters': filters, 'clear_url': reverse('runs:findings'), 'page': page, 'rows': rows,
        'can_triage': request.user.has_perm('runs.change_finding'),
        'can_act': request.user.has_perm('runs.act_finding'), 'statuses': STATUSES})


@member
def finding(request, pk):
    need(request, 'view_finding')
    f = get_object_or_404(Finding.objects.select_related('run'), pk=pk)
    d = f.data or {}
    text = {k: line(str(d.get(k) or ''), 0) if k in ('name',) else clean(str(d.get(k) or ''))
            for k in ('name', 'summary', 'evidence', 'report', 'confidence_rationale', 'counterevidence',
                      'verification_note')}
    bindings = []
    for b in d.get('traffic_bindings') or []:
        snap = b.get('snapshot') if isinstance(b, dict) and isinstance(b.get('snapshot'), dict) else {}
        bindings.append({'role': line(str(b.get('role') or ''), 40) if isinstance(b, dict) else '',
                         'method': line(str(snap.get('method') or ''), 12),
                         'url': line(str(snap.get('url') or ''), 300),
                         'status': line(str(snap.get('status') or ''), 8),
                         'at': snap.get('captured_at') or ''})
    return TemplateResponse(request, 'runs/finding_detail.html', {
        'title': text['name'] or f'Finding {f.finding_id}', 'f': f, 'd': d, 'text': text, 'bindings': bindings,
        'revisions': f.revisions.order_by('-rev'), 'packages': f.evidence.order_by('-fetched_at'),
        'retests': _retests(f.retests), 'can_triage': request.user.has_perm('runs.change_finding'),
        'can_act': request.user.has_perm('runs.act_finding'),
        'overdue': f.due_at is not None and f.due_at < timezone.localdate() and d.get('status') not in CLOSED})


CLOSED = ('fixed', 'resolved', 'false_positive', 'risk_accepted', 'duplicate', 'ignored')
VERDICT_TONES = {'fixed': 'green', 'not_fixed': 'red', 'still_vulnerable': 'red', 'vulnerable': 'red',
                 'inconclusive': 'amber'}


def _retests(rows):
    out = []
    for r in rows or []:
        if not isinstance(r, dict):
            continue
        verdict = line(str(r.get('verdict') or ''), 30)
        out.append({'id': line(str(r.get('id') or ''), 20), 'status': line(str(r.get('status') or ''), 30),
                    'verdict': verdict, 'tone': VERDICT_TONES.get(verdict.lower(), 'quiet'),
                    'summary': clean(str(r.get('summary') or ''))[:MAX_SHOWN],
                    'when': r.get('finished_at') or r.get('created_at') or ''})
    return out


@member
def triage(request, pk):
    need(request, 'change_finding')
    f = get_object_or_404(Finding.objects.select_related('run'), pk=pk)
    initial = {'cvss': f.cvss_vector, 'cwe': ', '.join(f.cwe), 'owasp': ', '.join(f.owasp), 'note': f.triage_note,
               'due_at': f.due_at}
    from reports.classify import active
    try:
        categories = active()['categories']
    except ValueError as exc:
        categories = []
        messages.error(request, f'classification.json cannot be used: {exc}')
    form = TriageForm(request.POST or None, initial=initial, categories=categories, current=f.category)
    if request.method == 'POST' and form.is_valid():
        d = form.cleaned_data
        try:
            services.triage(actor(request), f.run.key, f.finding_id, cvss=d['cvss'], cwe=d['cwe'],
                            owasp=d['owasp'], exclude=d['exclude'], clear_class=d['clear_class'], note=d['note'],
                            due_at=d['due_at'], category=d['category'])
            messages.success(request, f'Saved triage for finding {f.finding_id}.')
            return redirect('runs:finding', f.pk)
        except FAILURES as exc:
            fail(request, exc)
    name = line(f.data.get('name') or f.data.get('vulnclass') or '', 120)
    return form_page(request, form, 'Triage a finding', subject=name or f'Finding {f.finding_id}',
                     back=reverse('runs:finding', args=[f.pk]), submit='Save triage',
                     facts=[('Finding', f'{f.finding_id} {name}'.strip()), ('Run', f.run.key),
                            ('ARTEX severity', str(f.data.get('severity') or 'unrated')),
                            ('Category', f.category or 'none set')],
                     intro='ARTEX has no CVSS and only free-text classes, so these are set by a person. '
                           'Excluded findings stay out of reports.')
