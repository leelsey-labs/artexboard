# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.contrib import admin, messages
from django.contrib.admin.utils import unquote
from django.shortcuts import get_object_or_404, redirect
from django.urls import path, reverse
from django.utils.html import format_html

from config.admin import PlainTitle
from core import ui
from core.text import line

from .. import services
from ..forms import AnswerForm, TriageForm
from ..models import CheckProfile, Finding, Question
from ..overview import question_text
from .common import FAILURES, MAX_SHOWN, ReadOnlyMixin, actor, fail, form_page, need, pretty


@admin.register(CheckProfile)
class CheckProfileAdmin(PlainTitle, admin.ModelAdmin):
    list_display = ('slug', 'version', 'task_mode', 'coverage_profile', 'time_limit', 'runs_count', 'created_at')
    list_filter = ('task_mode', 'coverage_profile')
    search_fields = ('slug',)
    save_as = True
    fieldsets = (
        (None, {'fields': ('slug', 'version', 'notes')}),
        ('ARTEX task', {'fields': ('task_mode', 'coverage_profile', 'coverage_risk_classes', 'timeout_seconds',
                                   'plan_quiet_mode', 'turbo', 'target_gate')}),
        ('LLM', {'fields': ('llm_profiles',),
                 'description': 'Pinning keeps the check on the providers named here. Profile names are looked up '
                                'in ARTEX when a run starts; see LLM profiles.'}),
        ('Templates', {'fields': ('goal_template', 'description_template'),
                       'description': 'Django templates over the target: {{ base_url }}, {{ hosts|join:", " }}, '
                                      '{{ run_key }}, {{ root_domain }}, {{ engagement_id }}. A field the run does '
                                      'not have is an error.'}),
        ('Rules and scope', {'fields': ('intercept_rules', 'scope')}),
    )

    @admin.display(description='Time limit', ordering='timeout_seconds')
    def time_limit(self, obj):
        h, m = divmod(obj.timeout_seconds // 60, 60)
        return f'{h} h {m} min' if h else f'{m} min'

    @admin.display(description='Runs')
    def runs_count(self, obj):
        return obj.runs.count()

    def get_readonly_fields(self, request, obj=None):
        # A version that has run stays as it ran; save it as a new version instead.
        if obj and obj.runs.exists():
            return [f.name for f in self.model._meta.fields]
        return ()


class QuestionState(admin.SimpleListFilter):
    title = 'state'
    parameter_name = 'state'

    def lookups(self, request, model_admin):
        return (('waiting', 'Waiting for an answer'), ('answered', 'Answered'), ('moved', 'Moved on'))

    def queryset(self, request, qs):
        return {'waiting': qs.filter(answered=False, resumed=False), 'answered': qs.filter(answered=True),
                'moved': qs.filter(answered=False, resumed=True)}.get(self.value(), qs)


@admin.register(Question)
class QuestionAdmin(ReadOnlyMixin, admin.ModelAdmin):
    list_display = ('question', 'run_link', 'state', 'asked', 'answer_link')
    list_filter = (QuestionState, 'run__engagement')
    search_fields = ('run__key', 'intent_id', 'text')
    readonly_fields = ('run', 'seq', 'intent_id', 'ts', 'text', 'answered', 'answered_by', 'answered_at',
                       'request_id', 'paused', 'resumed')
    exclude = ('answer',)

    @admin.display(description='Question')
    def question(self, obj):
        return question_text(obj.text, 200)

    @admin.display(description='Run')
    def run_link(self, obj):
        return format_html('<a class="ab-id" href="{}">{}</a><div class="ab-quiet">{}</div>',
                           reverse('admin:runs_run_change', args=[obj.run_id]), obj.run.key, obj.run.engagement)

    @admin.display(description='State')
    def state(self, obj):
        if obj.answered:
            return ui.badge(f'answered by {obj.answered_by}' if obj.answered_by else 'answered', 'green')
        if obj.resumed:
            return ui.badge('moved on', 'quiet')
        return ui.badge('waiting', 'amber')

    @admin.display(description='Asked', ordering='seq')
    def asked(self, obj):
        return ui.ago(obj.ts or None)

    @admin.display(description='')
    def answer_link(self, obj):
        if not obj.open:
            return ''
        return format_html('<a class="ab-btn is-primary" href="{}">Answer</a>',
                           reverse('admin:runs_question_answer', args=[obj.pk]))

    def get_urls(self):
        return [path('<int:pk>/answer/', self.admin_site.admin_view(self.answer_view),
                     name='runs_question_answer')] + super().get_urls()

    def answer_view(self, request, pk):
        need(request, 'answer_question')
        q = get_object_or_404(Question.objects.select_related('run'), pk=pk)
        form = AnswerForm(request.POST or None)
        if request.method == 'POST' and form.is_valid():
            try:
                services.answer(actor(request), q.run.key, q.intent_id, form.cleaned_data['message'])
                messages.success(request, f'Sent your answer to intent {q.intent_id} of run {q.run.key}.')
                return redirect(reverse('admin:runs_run_change', args=[q.run.pk]))
            except FAILURES as exc:
                fail(request, exc)
        return form_page(request, self.admin_site, form, 'Answer a question', subject=q.run.key,
                         back=reverse('admin:runs_run_change', args=[q.run.pk]),
                         quote=question_text(q.text, MAX_SHOWN), quote_label='The agent asked',
                         submit='Send answer',
                         facts=[('Run', q.run.key), ('Engagement', q.run.engagement), ('Intent', q.intent_id)],
                         intro='An agent wrote this question from what the target returned. Check that it is '
                               'reasonable before sending anything secret.')


class SeverityFilter(admin.SimpleListFilter):
    title = 'severity'
    parameter_name = 'severity'

    def lookups(self, request, model_admin):
        return [(s, s) for s in ui.SEVERITIES]

    def queryset(self, request, qs):
        return qs.filter(data__severity__iexact=self.value()) if self.value() else qs


class ReportFilter(admin.SimpleListFilter):
    title = 'reports'
    parameter_name = 'excluded'

    def lookups(self, request, model_admin):
        return (('no', 'Included'), ('yes', 'Excluded'))

    def queryset(self, request, qs):
        return {'no': qs.filter(exclude=False), 'yes': qs.filter(exclude=True)}.get(self.value(), qs)


@admin.register(Finding)
class FindingAdmin(ReadOnlyMixin, admin.ModelAdmin):
    list_display = ('sev', 'name', 'run_link', 'verification', 'evidence_badge', 'cvss', 'classes', 'triage_link')
    list_display_links = ('name',)
    list_filter = (SeverityFilter, ReportFilter, 'run__engagement')
    search_fields = ('finding_id', 'run__key', 'fingerprint', 'data__name')
    change_form_template = 'admin/runs/finding/detail.html'

    def get_queryset(self, request):
        return super().get_queryset(request).select_related('run').prefetch_related('evidence')

    @admin.display(description='Severity')
    def sev(self, obj):
        return ui.severity(obj.data.get('severity'))

    @admin.display(description='Finding')
    def name(self, obj):
        text = line(obj.data.get('name') or obj.data.get('vulnclass') or f'finding {obj.finding_id}', 120)
        if obj.exclude:
            return format_html('{} {}', text, ui.badge('excluded', 'quiet'))
        return text

    @admin.display(description='Run')
    def run_link(self, obj):
        return format_html('<a class="ab-id" href="{}">{}</a><div class="ab-quiet">{}</div>',
                           reverse('admin:runs_run_change', args=[obj.run_id]), obj.run.key, obj.run.engagement)

    @admin.display(description='Verification')
    def verification(self, obj):
        return ui.verification(obj.data.get('verification_status'))

    @admin.display(description='Evidence')
    def evidence_badge(self, obj):
        ev = max(obj.evidence.all(), key=lambda e: (e.fetched_at, e.id), default=None)
        return ui.evidence(ev.verify if ev else '')

    @admin.display(description='CVSS', ordering='cvss_score')
    def cvss(self, obj):
        return format_html('<span class="ab-num">{}</span>', obj.cvss_score) if obj.cvss_score is not None else '–'

    @admin.display(description='Classes')
    def classes(self, obj):
        return ', '.join([*obj.cwe, *obj.owasp]) or '–'

    @admin.display(description='')
    def triage_link(self, obj):
        return format_html('<a class="ab-btn" href="{}">Triage</a>', reverse('admin:runs_finding_triage', args=[obj.pk]))

    def get_urls(self):
        return [path('<int:pk>/triage/', self.admin_site.admin_view(self.triage_view),
                     name='runs_finding_triage')] + super().get_urls()

    def change_view(self, request, object_id, form_url='', extra_context=None):
        f = self.get_object(request, unquote(object_id))
        if f is not None:
            d = f.data or {}
            text = {k: line(str(d.get(k) or ''), 0) if k in ('name',) else str(d.get(k) or '')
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
            extra_context = {**(extra_context or {}), 'title': text['name'] or f'Finding {f.finding_id}',
                             'subtitle': None, 'f': f, 'd': d, 'text': text, 'bindings': bindings,
                             'revisions': f.revisions.order_by('-rev'), 'packages': f.evidence.order_by('-fetched_at'),
                             'retests_json': pretty(f.retests),
                             'can_triage': request.user.has_perm('runs.change_finding')}
        return super().change_view(request, object_id, form_url, extra_context)

    def triage_view(self, request, pk):
        need(request, 'change_finding')
        f = get_object_or_404(Finding.objects.select_related('run'), pk=pk)
        initial = {'cvss': f.cvss_vector, 'cwe': ', '.join(f.cwe), 'owasp': ', '.join(f.owasp), 'note': f.triage_note}
        form = TriageForm(request.POST or None, initial=initial)
        if request.method == 'POST' and form.is_valid():
            d = form.cleaned_data
            try:
                services.triage(actor(request), f.run.key, f.finding_id, cvss=d['cvss'], cwe=d['cwe'],
                                owasp=d['owasp'], exclude=d['exclude'], clear_class=d['clear_class'], note=d['note'])
                messages.success(request, f'Saved triage for finding {f.finding_id}.')
                return redirect(reverse('admin:runs_finding_change', args=[f.pk]))
            except FAILURES as exc:
                fail(request, exc)
        name = line(f.data.get('name') or f.data.get('vulnclass') or '', 120)
        return form_page(request, self.admin_site, form, 'Triage a finding', subject=name or f.finding_id,
                         back=reverse('admin:runs_finding_change', args=[f.pk]), submit='Save triage',
                         facts=[('Finding', f'{f.finding_id} {name}'.strip()), ('Run', f.run.key),
                                ('ARTEX severity', str(f.data.get('severity') or 'unrated'))],
                         intro='ARTEX has no CVSS and only free-text classes, so these are set by a person. '
                               'Excluded findings stay out of reports.')
