# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import datetime as dt

from django.contrib import admin, messages
from django.contrib.admin.utils import unquote
from django.http import Http404, HttpResponseNotAllowed
from django.shortcuts import get_object_or_404, redirect
from django.urls import path, reverse
from django.utils.html import format_html

from core import ui
from core.text import line

from .. import services
from ..forms import ExtendForm, PublishForm, StartRunForm, StopForm
from ..models import Run
from ..overview import question_text
from ..services import limit
from .approvals import approvals_view
from .common import FAILURES, SEVERITY_RANK, ReadOnlyMixin, actor, fail, form_page, need, pretty

GOAL_TONES = {'met': 'green', 'open': 'blue', 'abandoned': 'quiet'}
# action: (permission, label for the message)
RUN_ACTIONS = {'sync': ('view_run', 'Synced'), 'pause': ('control_run', 'Paused'),
               'resume': ('control_run', 'Resumed'), 'submit': ('start_run', 'Submitted')}


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0


def _llm(run, live):
    """The LLMs the run pinned, by the names its check profile gave, and what the last sync saw in use."""
    ids = [str(i) for i in (run.request or {}).get('llm_profile_ids') or []]
    names = dict(zip(ids, run.profile.llm_profiles or []))
    active = str(live.get('llm_active') or '')
    state = str(live.get('llm_failover') or '')
    return {
        'chain': [names.get(i, f'#{i}') for i in ids],
        'active': names.get(active, f'#{active}' if active else ''),
        'failover': state if state not in ('', 'default', 'ready') else '',
        'reason': live.get('llm_failover_reason') or '',
        'usage': [{**u, 'input': f'{_int(u.get("input_tokens")):,}', 'output': f'{_int(u.get("output_tokens")):,}'}
                  for u in live.get('llm_usage') or [] if isinstance(u, dict)],
        'usage_error': live.get('llm_usage_error') or '',
    }


def _time_limit(run):
    return {'limit': limit.describe(limit.limit_seconds(run)), 'ends': limit.deadline(run),
            'held': run.running_since is not None and run.paused_since is not None, 'paused_at': run.limit_paused_at}


def _sync(run):
    _, _, errors = services.sync_runs([run.key])[0]
    if errors:
        raise services.ServiceError('; '.join(errors))


def _refresh(request, run):
    """Re-read a task after a control action so the page shows its new state. The action itself already took
    effect, so a failure here is only a warning."""
    try:
        _sync(run)
    except FAILURES as exc:
        messages.warning(request, f'{run.key}: done, but the page could not refresh ({line(str(exc), 300)}); '
                                  'sync again to see the current state.')


@admin.register(Run)
class RunAdmin(ReadOnlyMixin, admin.ModelAdmin):
    list_display = ('run_key', 'engagement', 'target', 'state_badge', 'artex_badge', 'waiting', 'created')
    list_display_links = ('run_key',)
    list_filter = ('state', 'engagement', 'profile__slug')
    search_fields = ('key', 'task_id', 'engagement', 'base_url')
    actions = ('sync_runs', 'submit_runs', 'pause_runs', 'resume_runs')
    change_form_template = 'admin/runs/run/detail.html'
    list_per_page = 50

    @admin.display(description='Run', ordering='key')
    def run_key(self, obj):
        return format_html('<span class="ab-id">{}</span><div class="ab-quiet">{}</div>', obj.key, obj.profile)

    @admin.display(description='Target')
    def target(self, obj):
        return line((obj.hosts or [''])[0] or obj.base_url, 80)

    @admin.display(description='State', ordering='state')
    def state_badge(self, obj):
        return ui.run_state(obj.state)

    @admin.display(description='ARTEX')
    def artex_badge(self, obj):
        live = obj.live or {}
        out = ui.task_status(live.get('status'), bool(live.get('paused')))
        if live.get('synced_at') and not live.get('guards_ok', True):
            out = format_html('{} {}', out, ui.badge('guardrail broken', 'red'))
        return out

    @admin.display(description='Waiting on you')
    def waiting(self, obj):
        live = obj.live or {}
        a, q = _int(live.get('pending_approvals')), _int(live.get('open_questions'))
        parts = [f'{a} approval{"s" if a != 1 else ""}' if a else '', f'{q} question{"s" if q != 1 else ""}' if q else '']
        text = ', '.join(p for p in parts if p)
        return ui.badge(text, 'amber') if text else format_html('<span class="ab-quiet">{}</span>', 'nothing')

    @admin.display(description='Started', ordering='created_at')
    def created(self, obj):
        return ui.ago(obj.created_at)

    def get_urls(self):
        view = self.admin_site.admin_view
        return [
            path('start/', view(self.start_view), name='runs_run_start'),
            path('approvals/', view(lambda request: approvals_view(self.admin_site, request)),
                 name='runs_run_approvals'),
            path('<int:pk>/extend/', view(self.extend_view), name='runs_run_extend'),
            path('<int:pk>/stop/', view(self.stop_view), name='runs_run_stop'),
            path('<int:pk>/publish/', view(self.publish_view), name='runs_run_publish'),
            path('<int:pk>/do/<str:action>/', view(self.action_view), name='runs_run_action'),
        ] + super().get_urls()

    # Detail page

    def change_view(self, request, object_id, form_url='', extra_context=None):
        run = self.get_object(request, unquote(object_id))
        if run is not None:
            extra_context = {**(extra_context or {}), **self.detail(request, run)}
        return super().change_view(request, object_id, form_url, extra_context)

    def detail(self, request, run):
        live = run.live or {}
        user = request.user
        findings = []
        for f in run.findings.prefetch_related('evidence'):
            d = f.data or {}
            ev = max(f.evidence.all(), key=lambda e: (e.fetched_at, e.id), default=None)
            findings.append({
                'obj': f, 'sev': str(d.get('severity') or '').lower(), 'name': line(d.get('name') or d.get('vulnclass') or '', 120),
                'verification': d.get('verification_status'), 'evidence': ev.verify if ev else '',
            })
        findings.sort(key=lambda x: (SEVERITY_RANK.get(x['sev'], 9), -(x['obj'].cvss_score or 0), x['obj'].finding_id))
        counts = {}
        for x in findings:
            if not x['obj'].exclude:
                counts[x['sev'] or 'unrated'] = counts.get(x['sev'] or 'unrated', 0) + 1
        goals = [{'text': line(str(g.get('text') or ''), 300), 'state': line(str(g.get('state') or ''), 20),
                  'tone': GOAL_TONES.get(g.get('state'), 'quiet'), 'reason': line(str(g.get('waiver_reason') or ''), 200)}
                 for g in (run.goals or []) if isinstance(g, dict)]
        last = live.get('last_activity')
        return {
            'title': f'Run {run.key}', 'subtitle': None, 'run': run, 'live': live, 'findings': findings,
            'last_activity': dt.datetime.fromtimestamp(last, dt.UTC) if _int(last) else None,
            'severity_counts': [(s, counts[s]) for s in (*SEVERITY_RANK, 'unrated') if s in counts],
            'goals': goals, 'goals_open': sum(1 for g in goals if g['state'] == 'open'),
            'questions': [{'obj': q, 'text': question_text(q.text, 400)} for q in run.questions.order_by('-seq')[:20]],
            'reports': run.reports.order_by('-generated_at')[:10],
            'scope_rows': [{k: line(str(r.get(k) or ''), 120) for k in ('kind', 'value', 'error')} | {'added': bool(r.get('added'))}
                           for r in (run.scope or []) if isinstance(r, dict)],
            'guard_broken': bool(live.get('synced_at')) and not live.get('guards_ok', True),
            'guard_text': services.guard_text(live),
            'time_limit': _time_limit(run),
            'approvals': _int(live.get('pending_approvals')),
            'request_json': pretty(run.request), 'outcome_json': pretty(run.outcome),
            'can_control': bool(run.task_id) and run.state == Run.State.ACTIVE and user.has_perm('runs.control_run'),
            'can_submit': services.needs_submit(run) and user.has_perm('runs.start_run'),
            'can_sync': bool(run.task_id) and user.has_perm('runs.view_run'),
            'can_publish': run.state in (Run.State.INGESTED, Run.State.REPORTED, Run.State.FINISHED, Run.State.ACTIVE)
            and user.has_perm('runs.publish_report'),
            'paused': bool(live.get('paused')),
            'llm': _llm(run, live),
            'last_error': line(run.last_error, 600),
        }

    def action_view(self, request, pk, action):
        if request.method != 'POST':
            return HttpResponseNotAllowed(['POST'])
        if action not in RUN_ACTIONS:
            raise Http404('no such action')
        perm, verb = RUN_ACTIONS[action]
        need(request, perm)
        run = get_object_or_404(Run, pk=pk)
        try:
            if action == 'sync':
                _sync(run)
            elif action == 'submit':
                services.submit(actor(request), run.key)
            else:
                (services.pause if action == 'pause' else services.resume)(actor(request), run.task_id)
                _refresh(request, run)
            messages.success(request, f'{verb} run {run.key}.')
        except FAILURES as exc:
            fail(request, exc)
        return redirect(self._back(run))

    # Bulk actions

    def _bulk(self, request, queryset, perm, fn, verb):
        need(request, perm)
        done = 0
        for r in queryset:
            try:
                fn(r)
                done += 1
            except FAILURES as exc:
                fail(request, f'{r.key}: {exc}')
        if done:
            messages.success(request, f'{verb} {done} run{"s" if done != 1 else ""}.')

    @admin.action(description='Sync selected runs from ARTEX')
    def sync_runs(self, request, queryset):
        self._bulk(request, queryset, 'view_run', _sync, 'Synced')

    @admin.action(description='Finish submitting selected runs')
    def submit_runs(self, request, queryset):
        self._bulk(request, queryset, 'start_run', lambda r: services.submit(actor(request), r.key), 'Submitted')

    @admin.action(description='Pause selected tasks')
    def pause_runs(self, request, queryset):
        def one(r):
            services.pause(actor(request), r.task_id)
            _refresh(request, r)
        self._bulk(request, queryset, 'control_run', one, 'Paused')

    @admin.action(description='Resume selected tasks')
    def resume_runs(self, request, queryset):
        def one(r):
            services.resume(actor(request), r.task_id)
            _refresh(request, r)
        self._bulk(request, queryset, 'control_run', one, 'Resumed')

    # Forms

    def _back(self, run):
        return reverse('admin:runs_run_change', args=[run.pk])

    def _facts(self, run):
        return [('Run', run.key), ('Engagement', run.engagement), ('Target', run.base_url),
                ('ARTEX task', run.task_id or 'not created yet')]

    def start_view(self, request):
        need(request, 'start_run')
        form = StartRunForm(request.POST or None)
        if request.method == 'POST' and form.is_valid():
            d = form.cleaned_data
            try:
                r = services.start_run(actor(request), d['profile'], d['base_url'], d['hosts'], d['root_domain'],
                                       d['engagement'])
                messages.success(request, f'Started run {r.key} as ARTEX task {r.task_id or "(pending)"}.')
                return redirect(self._back(r))
            except FAILURES as exc:
                fail(request, exc)
        return form_page(request, self.admin_site, form, 'Start a run', submit='Start run',
                         back=reverse('admin:runs_run_changelist'), subject='Runs',
                         intro='The profile is rendered for this target and sent to ARTEX with turbo off, the target '
                               'gate on and a time limit. Hosts outside the scope rows wait for your approval.')

    def extend_view(self, request, pk):
        need(request, 'control_run')
        run = get_object_or_404(Run, pk=pk)
        form = ExtendForm(request.POST or None)
        if request.method == 'POST' and form.is_valid():
            try:
                reply = services.extend(actor(request), run.task_id, form.cleaned_data['seconds'])
                messages.success(request, f'Extended task {run.task_id} by {form.cleaned_data["seconds"]} seconds'
                                          + ("; ARTEX has no time limit for it, so only the board's limit moved."
                                             if isinstance(reply, dict) and reply.get('board_only') else '.'))
                return redirect(self._back(run))
            except FAILURES as exc:
                fail(request, exc)
        return form_page(request, self.admin_site, form, 'Extend the time limit', subject=run.key,
                         back=self._back(run), submit='Extend', facts=self._facts(run),
                         intro='Adds time to the task’s limit, up to an hour at a time.')

    def stop_view(self, request, pk):
        need(request, 'control_run')
        run = get_object_or_404(Run, pk=pk)
        form = StopForm(request.POST or None)
        if request.method == 'POST' and form.is_valid():
            d = form.cleaned_data
            try:
                n = services.stop(actor(request), run.task_id, d['reason'], resume=d['resume'])
                messages.success(request, f'Stopped task {run.task_id}: waived {n} open goal{"s" if n != 1 else ""}.')
                return redirect(self._back(run))
            except FAILURES as exc:
                fail(request, exc)
        return form_page(request, self.admin_site, form, 'Stop the task', subject=run.key, back=self._back(run),
                         submit='Stop task', danger=True, facts=self._facts(run),
                         intro='ARTEX has no stop button. Every open goal is waived with your reason, so the planner '
                               'judges the task complete and winds it down. This cannot be undone from here.')

    def publish_view(self, request, pk):
        need(request, 'publish_report')
        run = get_object_or_404(Run, pk=pk)
        form = PublishForm(request.POST or None)
        if request.method == 'POST' and form.is_valid():
            from reports.publish import GateFailed, publish
            d = form.cleaned_data
            try:
                baseline = Run.objects.get(key=d['baseline']) if d['baseline'] else None
                rep, _ = publish(run, actor(request), draft=d['draft'], baseline=baseline)
                messages.success(request, f'Published {rep.kind} report {rep.report_id}.')
                return redirect(reverse('admin:reports_report_change', args=[rep.pk]))
            except Run.DoesNotExist:
                fail(request, f'no run with key {d["baseline"]!r}')
            except GateFailed as exc:
                fail(request, 'The quality gate stopped this final report: ' + '; '.join(exc.failures))
            except FAILURES as exc:
                fail(request, exc)
        return form_page(request, self.admin_site, form, 'Publish a report', subject=run.key, back=self._back(run),
                         submit='Publish report', facts=self._facts(run),
                         intro='A final report needs every finding to have verified, current evidence and the run '
                               'to have ended with its guardrails intact. A draft skips those checks.')
