# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""ARTEX tasks: the list with batch control, and one task's settings, goals, constraints, scope and rules. New
tasks start as board runs, which check the engagement first; the console has no way round that."""

from django import forms
from django.contrib import messages
from django.http import Http404
from django.shortcuts import redirect
from django.urls import reverse
from django.views.decorators.http import require_POST

from artex.client import valid_id
from core.access import member, need
from core.pages import form_page
from core.text import clean

from ..forms import Plain, text_field
from ..pages import VIEW, act, guarded_page, live, may, perm, render, tidy, weaken_page
from ..services import tasks as svc

MANAGE = perm('manage_tasks')
BULK = {'pause': 'Paused', 'resume': 'Resumed', 'resume_planning': 'Resumed planning for', 'archive': 'Archiving',
        'category': 'Moved'}


def _back(task_id):
    return reverse('console:task', args=[task_id])


def _ids(request):
    return request.POST.getlist('pk')


@member
def task_list(request):
    need(request, VIEW)
    q = (request.GET.get('q') or '').strip().lower()
    status = request.GET.get('status') or ''
    cat = request.GET.get('category') or ''
    rows, error = live(lambda: svc.tasks())
    cats, _ = live(svc.categories)
    rows = [t for t in tidy(rows or [], 200) if isinstance(t, dict)
            and (not q or q in f"{t.get('id')} {t.get('name')} {t.get('description')}".lower())
            and (not status or t.get('status') == status)
            and (not cat or str(t.get('category_id') or '') == cat)]
    rows.sort(key=lambda t: (not t.get('pinned'), -(t.get('created_unix') or 0)))
    owned = dict(svc.Run.objects.filter(task_id__in=[str(t.get('id')) for t in rows]).values_list('task_id', 'pk'))
    for t in rows:
        t['run_pk'] = owned.get(str(t.get('id')))
        t['loose'] = t.get('turbo') or not t.get('target_gate')
    return render(request, 'console/tasks/list.html', {
        'title': 'Tasks', 'rows': rows, 'error': error, 'categories': tidy(cats or [], 80), 'q': q,
        'status': status, 'category': cat, 'statuses': ('created', 'running', 'paused', 'done', 'failed'),
        'can_manage': may(request, 'manage_tasks')}, 'tasks')


@member
@require_POST
def bulk(request):
    need(request, MANAGE)
    action = request.POST.get('action')
    if action not in BULK:
        raise Http404('no such action')
    picked = _ids(request)

    def apply(who):
        if action == 'archive':
            return svc.archive(who, picked)
        if action == 'category':
            return svc.set_category(who, picked, request.POST.get('category_id') or None)
        return svc.control(who, picked, action)
    def done(result):
        errors = svc.batch_errors(result)
        if errors:
            messages.warning(request, f'{len(errors)} of {len(picked)} failed: ' + '; '.join(errors[:10]))
        return f'{BULK[action]} {len(picked) - len(errors)} task(s).'
    return act(request, apply, done, reverse('console:tasks'))


class NameForm(Plain):
    name = text_field('Name', svc.MAX_NAME)


class GoalForm(Plain):
    multiline = ('text',)
    text = text_field('Goal', svc.MAX_TEXT, rows=3)


class ConstraintForm(Plain):
    multiline = ('text',)
    kind = forms.ChoiceField(choices=[(k, k) for k in svc.CONSTRAINT_KINDS])
    text = text_field('Constraint', svc.MAX_TEXT, rows=2)


class ScopeForm(Plain):
    kind = forms.ChoiceField(choices=[(k, k) for k in svc.SCOPE_KINDS])
    value = text_field('Value', 500)
    note = text_field('Note', 500, required=False)


class RuleForm(Plain):
    action = forms.ChoiceField(choices=[('block', 'block'), ('allow', 'allow')])
    kind = forms.ChoiceField(choices=[(k, k) for k in svc.RULE_KINDS])
    pattern = text_field('Pattern', 500)
    note = text_field('Note', 500, required=False)


class WaiveForm(Plain):
    reason = text_field('Reason', 500, rows=2, help_text='Recorded on the goal in ARTEX and in the audit log.')


@member
def detail(request, task_id):
    need(request, VIEW)
    data, error = live(lambda: {
        'task': svc.task(task_id), 'goals': svc.part(task_id, 'goals', 'goals'),
        'constraints': svc.part(task_id, 'constraints', 'constraints'), 'scope': svc.part(task_id, 'scope'),
        'rules': svc.part(task_id, 'intercept-rules', 'rules'), 'intents': svc.intents(task_id, 50)})
    if data is None:
        return render(request, 'console/tasks/detail.html', {'title': f'Task {task_id}', 'error': error,
                                                              'task_id': task_id}, 'tasks')
    goals = [{**tidy(g, 120), 'text': clean(str(g.get('text') or ''))[:svc.MAX_TEXT]}
             for g in data['goals'] if isinstance(g, dict)]
    constraints = [{**tidy(c, 120), 'text': clean(str(c.get('text') or ''))[:svc.MAX_TEXT]}
                   for c in data['constraints'] if isinstance(c, dict)]
    scope = data['scope'] if isinstance(data['scope'], dict) else {}
    t = tidy(data['task'], 400)
    return render(request, 'console/tasks/detail.html', {
        'title': t.get('name') or f'Task {task_id}', 'task_id': task_id, 'task': t, 'goals': goals,
        'constraints': constraints, 'scope': [{**s, 'shown': s.get('domain') or s.get('net') or s.get('value')
                                                or s.get('company_name') or ''}
                                               for s in tidy(scope.get('scope') or [], 200) if isinstance(s, dict)],
        'egress': tidy(scope.get('egress') or [], 200), 'rules': tidy(data['rules'], 300),
        'intents': tidy(data['intents'], 200), 'run': svc.owner(task_id),
        'can_manage': may(request, 'manage_tasks'), 'can_weaken': may(request, 'weaken_guardrail'),
        'name_form': NameForm(initial={'name': t.get('name')}), 'goal_form': GoalForm(),
        'constraint_form': ConstraintForm(), 'scope_form': ScopeForm(), 'rule_form': RuleForm()}, 'tasks')


# Single-step changes posted from the task page.

def _form_action(request, task_id, form_class, apply, done):
    need(request, MANAGE)
    form = form_class(request.POST)
    if not form.is_valid():
        messages.error(request, '; '.join(f'{k}: {" ".join(v)}' for k, v in form.errors.items()))
        return redirect(_back(task_id))
    return act(request, lambda who: apply(who, form.cleaned_data), done, _back(task_id))


@member
@require_POST
def task_do(request, task_id, action):
    d = request.POST
    simple = {
        'rename': (NameForm, lambda who, c: svc.rename(who, task_id, c['name']), 'Renamed the task.'),
        'goal': (GoalForm, lambda who, c: svc.add_goal(who, task_id, c['text']), 'Added the goal.'),
        'constraint': (ConstraintForm, lambda who, c: svc.constraint(who, task_id, c['kind'], c['text']),
                       'Added the constraint.'),
    }
    if action in simple:
        return _form_action(request, task_id, *simple[action])
    need(request, MANAGE)
    ops = {
        'pin': (lambda who: svc.pin(who, task_id, d.get('on') == '1'), 'Saved.'),
        'quiet': (lambda who: svc.quiet(who, task_id, d.get('on') == '1'), 'Saved.'),
        'turbo-off': (lambda who: svc.guard(who, task_id, turbo=False), 'Turbo is off: every approval waits for a '
                                                                        'person.'),
        'gate-on': (lambda who: svc.guard(who, task_id, target_gate=True), 'The target gate is on.'),
        'pause': (lambda who: svc.control(who, [task_id], 'pause'), 'Paused.'),
        'resume': (lambda who: svc.control(who, [task_id], 'resume'), 'Resumed.'),
        'resume_planning': (lambda who: svc.control(who, [task_id], 'resume_planning'), 'Resumed planning.'),
        'archive': (lambda who: svc.archive(who, [task_id]), 'Archiving the task.'),
        'goal-delete': (lambda who: svc.delete_goal(who, task_id, d.get('id')), 'Deleted the goal.'),
        'constraint-delete': (lambda who: svc.delete_constraint(who, task_id, d.get('id')),
                              'Deleted the constraint.'),
        'scope-delete': (lambda who: svc.delete_scope(who, task_id, d.get('id')), 'Removed the scope row.'),
        'rerun-blocked': (lambda who: svc.rerun(who, task_id), 'Rerunning the blocked intents.'),
        'rerun': (lambda who: svc.rerun(who, task_id, d.get('id')), 'Rerunning the intent.'),
        'intent-pause': (lambda who: svc.intent_control(who, task_id, d.get('id'), 'pause'), 'Paused the intent.'),
        'intent-resume': (lambda who: svc.intent_control(who, task_id, d.get('id'), 'resume'),
                          'Resumed the intent.'),
    }
    if action == 'rule-delete':
        if not valid_id(str(d.get('id') or '')):
            raise Http404('no such rule')
        return redirect(reverse('console:task_rule_delete', args=[task_id, d.get('id')]))
    if action not in ops:
        raise Http404('no such action')
    fn, done = ops[action]
    return act(request, fn, done, _back(task_id))


@member
def rule_delete(request, task_id, rule_id):
    need(request, MANAGE)
    return weaken_page(request, f'Delete rule {rule_id} of task {task_id}', _back(task_id),
                       lambda who, reason: svc.delete_rule(who, task_id, rule_id, reason), 'Deleted the rule.',
                       intro='A block rule keeps the agents from a target, and enabled allow rules hold them to a '
                             'list; deleting either lets them reach more.')


@member
def goal_waive(request, task_id, goal_id):
    need(request, MANAGE)
    form = WaiveForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        return act(request, lambda who: svc.waive_goal(who, task_id, goal_id, form.cleaned_data['reason']),
                   'Waived the goal.', _back(task_id))
    return form_page(request, form, 'Waive a goal', subject=f'Task {task_id}', back=_back(task_id),
                     submit='Waive goal', danger=True,
                     intro='The goal is settled as abandoned, so the planner can judge the task complete without it.')


class CancelForm(Plain):
    reason = text_field('Reason', 500, rows=2)
    hard = forms.BooleanField(required=False, label='Delete for good',
                              help_text='Also removes the facts and findings only this intent produced.')


@member
def intent_cancel(request, task_id, intent_id):
    need(request, MANAGE)
    form = CancelForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        c = form.cleaned_data
        return act(request, lambda who: svc.intent_control(who, task_id, intent_id, 'cancel', c['reason'], c['hard']),
                   'Cancelled the intent.', _back(task_id))
    return form_page(request, form, 'Cancel an intent', subject=f'Task {task_id}, intent {intent_id}',
                     back=_back(task_id), submit='Cancel intent', danger=True)


def _widen_page(request, task_id, form_class, title, apply, done):
    """Scope rows and allow rules. Inside a run's engagement the service checks them against it; for a task no run
    owns they are a guardrail change."""
    need(request, MANAGE)
    owned = svc.owner(task_id) is not None
    return guarded_page(request, title, _back(task_id), form_class, apply, lambda _: not owned, done=done,
                        facts=[('Task', task_id)],
                        intro='Checked against the engagement of the run that owns this task.' if owned else
                        'No board run owns this task, so no engagement bounds it.')


@member
def scope_add(request, task_id):
    return _widen_page(request, task_id, ScopeForm, 'Add a scope row',
                       lambda who, c, reason: svc.add_scope(who, task_id, c['kind'], c['value'], c['note'], reason),
                       'Added the scope row.')


@member
def rule_add(request, task_id):
    return _widen_page(request, task_id, RuleForm, 'Add an intercept rule',
                       lambda who, c, reason: svc.rule(who, task_id, c['action'], c['kind'], c['pattern'], c['note'],
                                                       reason=reason),
                       'Saved the rule.')


@member
def loosen(request, task_id, what):
    changes = {
        'turbo-on': ('Turn turbo on', lambda who, r: svc.guard(who, task_id, turbo=True, reason=r),
                     'Turbo is on: ARTEX approves this task’s requests by itself.'),
        'gate-off': ('Turn the target gate off', lambda who, r: svc.guard(who, task_id, target_gate=False, reason=r),
                     'The target gate is off: new hosts are reached without approval.'),
        'timeout-off': ('Remove the time limit', lambda who, r: svc.clear_timeout(who, task_id, r),
                        'The task has no time limit now.'),
    }
    if what not in changes:
        raise Http404('no such change')
    title, apply, done = changes[what]
    return weaken_page(request, title, _back(task_id), apply, done, facts=[('Task', task_id)])


class DeleteForm(forms.Form):
    delete_findings = forms.BooleanField(required=False)
    delete_assets = forms.BooleanField(required=False)
    delete_traffic = forms.BooleanField(required=False)
    delete_files = forms.BooleanField(required=False)
    delete_llm_records = forms.BooleanField(required=False, label='Delete LLM records')


@member
def delete(request, task_id):
    need(request, MANAGE)
    form = DeleteForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        return act(request, lambda who: svc.delete(who, task_id, form.cleaned_data), f'Deleted task {task_id}.',
                   reverse('console:tasks'))
    return form_page(request, form, 'Delete the task', subject=f'Task {task_id}', back=_back(task_id),
                     submit='Delete task', danger=True,
                     intro='This cannot be undone. Tick what else goes with it; archiving keeps everything instead.')


@member
def categories(request):
    need(request, VIEW)
    if request.method == 'POST':
        need(request, MANAGE)
        d = request.POST
        return act(request, lambda who: svc.category(who, d.get('name'), d.get('id') or None,
                                                     d.get('delete') == '1'), 'Saved.',
                   reverse('console:categories'))
    rows, error = live(svc.categories)
    return render(request, 'console/tasks/categories.html', {
        'title': 'Task categories', 'rows': tidy(rows or [], 80), 'error': error,
        'can_manage': may(request, 'manage_tasks')}, 'tasks')

