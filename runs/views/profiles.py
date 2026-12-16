# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Check profiles. A version that has run stays as it ran: change it by saving a new version. Changes go to the
audit log under the person who made them."""

from django import forms
from django.contrib import messages
from django.db.models import Count, Max
from django.forms.models import model_to_dict
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import reverse

from audit.log import Log
from core.access import member
from core.pages import Filters, paginate

from ..models import CheckProfile
from ..services.limit import describe
from .common import FAILURES, OutcomeNotLogged, fail, need, pretty

SECTIONS = (
    ('', '', ('slug', 'version', 'notes')),
    ('ARTEX task', '', ('task_mode', 'coverage_profile', 'coverage_risk_classes', 'timeout_seconds', 'token_budget',
                        'plan_quiet_mode', 'turbo', 'target_gate')),
    ('LLM', 'Pinning keeps the check on the providers named here. Profile names are looked up in ARTEX when a run '
            'starts; see the LLM page.', ('llm_profiles',)),
    ('Templates', 'Django templates over the target: {{ base_url }}, {{ hosts|join:", " }}, {{ run_key }}, '
                  '{{ root_domain }}, {{ engagement_id }}. A field the run does not have is an error.',
     ('goal_template', 'description_template')),
    ('Rules and scope', '', ('intercept_rules', 'scope')),
)
FIELDS = [name for _, _, names in SECTIONS for name in names]


class ProfileForm(forms.ModelForm):
    class Meta:
        model = CheckProfile
        fields = FIELDS
        widgets = {'notes': forms.Textarea(attrs={'rows': 2}), 'goal_template': forms.Textarea(attrs={'rows': 5}),
                   'description_template': forms.Textarea(attrs={'rows': 4}),
                   'coverage_risk_classes': forms.Textarea(attrs={'rows': 2}),
                   'llm_profiles': forms.Textarea(attrs={'rows': 2}),
                   'intercept_rules': forms.Textarea(attrs={'rows': 8}), 'scope': forms.Textarea(attrs={'rows': 6})}


class ProfileFilters(Filters):
    task_mode = forms.ChoiceField(required=False)
    coverage_profile = forms.ChoiceField(required=False)

    def __init__(self, data=None):
        super().__init__(data)
        for name in ('task_mode', 'coverage_profile'):
            self.fields[name].choices = [('', 'Any'), *CheckProfile._meta.get_field(name).choices]


@member
def profile_list(request):
    need(request, 'view_checkprofile')
    filters = ProfileFilters(request.GET)
    qs = CheckProfile.objects.annotate(n_runs=Count('runs'))
    if q := filters.get('q'):
        qs = qs.filter(slug__icontains=q)
    for name in ('task_mode', 'coverage_profile'):
        if filters.get(name):
            qs = qs.filter(**{name: filters.get(name)})
    page = paginate(request, qs)
    return TemplateResponse(request, 'runs/profile_list.html', {
        'title': 'Check profiles', 'filters': filters, 'clear_url': reverse('runs:profiles'), 'page': page,
        'rows': [{'p': p, 'limit': describe(p.timeout_seconds)} for p in page],
        'can_add': request.user.has_perm('runs.add_checkprofile')})


@member
def detail(request, pk):
    need(request, 'view_checkprofile')
    p = get_object_or_404(CheckProfile, pk=pk)
    user = request.user
    has_run = p.runs.exists()
    return TemplateResponse(request, 'runs/profile_detail.html', {
        'title': str(p), 'p': p, 'limit': describe(p.timeout_seconds), 'has_run': has_run,
        'runs': p.runs.order_by('-created_at')[:10], 'run_count': p.runs.count(),
        'json': {k: pretty(getattr(p, k)) for k in ('coverage_risk_classes', 'llm_profiles', 'intercept_rules', 'scope')},
        'versions': CheckProfile.objects.filter(slug=p.slug).exclude(pk=p.pk).order_by('-version'),
        'can_edit': not has_run and user.has_perm('runs.change_checkprofile'),
        'can_add': user.has_perm('runs.add_checkprofile'), 'can_start': user.has_perm('runs.start_run')})


def _detail(p):
    return {'slug': p.slug, 'version': p.version, 'timeout_seconds': p.timeout_seconds,
            'token_budget': p.token_budget, 'turbo': p.turbo,
            'target_gate': p.target_gate, 'llm_profiles': p.llm_profiles}


def _form_page(request, form, title, back, submit, intro=''):
    sections = [{'title': t, 'help': h, 'fields': [form[n] for n in names]} for t, h, names in SECTIONS]
    return TemplateResponse(request, 'runs/profile_form.html', {
        'title': title, 'form': form, 'sections': sections, 'back': back, 'submit': submit, 'intro': intro})


def _save(request, form, action):
    """Save the form's profile with its audit record. None when it could not be saved; a saved profile whose
    outcome could not be recorded comes back with a warning."""
    p = form.save(commit=False)
    try:
        Log(request.user.get_username()).do(action, str(p), _detail(p), p.save)
    except OutcomeNotLogged as exc:
        fail(request, exc)
    except FAILURES as exc:
        fail(request, exc)
        return None
    return p


@member
def edit(request, pk=None):
    """Add a profile, or change one that has not run."""
    p = get_object_or_404(CheckProfile, pk=pk) if pk else None
    need(request, 'change_checkprofile' if p else 'add_checkprofile')
    if p is not None and p.schedules.exists():
        need(request, 'start_run')  # a schedule starts what this profile says, as changing the schedule would
    if p is not None and p.runs.exists():
        messages.error(request, f'{p} has run, so it stays as it ran. Save a new version instead.')
        return redirect('runs:profile', p.pk)
    form = ProfileForm(request.POST or None, instance=p)
    if request.method == 'POST' and form.is_valid():
        saved = _save(request, form, 'profile.change' if p else 'profile.create')
        if saved:
            messages.success(request, f'Saved check profile {saved}.')
            return redirect('runs:profile', saved.pk)
    back = reverse('runs:profile', args=[p.pk]) if p else reverse('runs:profiles')
    return _form_page(request, form, f'Change {p}' if p else 'Add a check profile', back, 'Save profile')


@member
def new_version(request, pk):
    """A copy of a profile as its next version, to change before saving."""
    need(request, 'add_checkprofile')
    source = get_object_or_404(CheckProfile, pk=pk)
    latest = CheckProfile.objects.filter(slug=source.slug).aggregate(v=Max('version'))['v'] or source.version
    initial = {**model_to_dict(source, fields=FIELDS), 'version': latest + 1}
    form = ProfileForm(request.POST or None, initial=initial)
    if request.method == 'POST' and form.is_valid():
        saved = _save(request, form, 'profile.create')
        if saved:
            messages.success(request, f'Saved check profile {saved}.')
            return redirect('runs:profile', saved.pk)
    return _form_page(request, form, f'New version of {source.slug}', reverse('runs:profile', args=[source.pk]),
                      'Save new version', intro=f'Starts as a copy of {source}. Runs already made keep the version '
                                                'they ran with.')
