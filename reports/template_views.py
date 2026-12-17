# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Pages for report templates (list, write or upload, check, preview against a run, delete) and for the
classification rules and categories."""

import json

from django import forms
from django.contrib import messages
from django.http import HttpResponse
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import reverse

from audit.log import AuditError, OutcomeNotLogged
from core.access import member, need
from core.pages import form_page
from runs.models import Run

from . import classify, library
from .render import DEFAULT_ID, DEFAULT_VERSION, MAX_TEMPLATE_BYTES, TEMPLATE_ID
from .snapshot import ReportError
from .views import inline_html

PERM = 'runs.publish_report'
PREVIEW_RUNS = 200


def _source(label):
    return forms.CharField(label=label, required=False, strip=False,
                           widget=forms.Textarea(attrs={'rows': 18, 'class': 'mono', 'spellcheck': 'false'}))


class TemplateForm(forms.Form):
    id = forms.RegexField(TEMPLATE_ID, label='Template id', max_length=63,
                          help_text='Lower-case letters, digits and hyphens. It names the folder and cannot change.')
    version = forms.IntegerField(min_value=1, max_value=1_000_000, initial=1,
                                 help_text='Recorded in every report made with it; raise it when you change it.')
    md = _source('report.md')
    md_file = forms.FileField(required=False, label='Upload report.md', help_text='Replaces the text above.')
    html = _source('report.html')
    html_file = forms.FileField(required=False, label='Upload report.html', help_text='Replaces the text above.')
    run = forms.TypedChoiceField(required=False, coerce=int, empty_value=None, label='Preview with run',
                                 help_text='Preview renders this run\'s current data. Nothing is written.')

    def __init__(self, *args, editing=False, runs=(), **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['run'].choices = [('', 'Choose a run'), *((r.pk, f'{r.key} ({r.engagement})') for r in runs)]
        if editing:
            self.fields['id'].disabled = True

    def clean_id(self):
        tid = self.cleaned_data['id']
        if tid == 'new' and not self.fields['id'].disabled:
            raise forms.ValidationError('"new" names the page for a new template; choose another id')
        return tid

    def _upload(self, name):
        f = self.cleaned_data.get(f'{name}_file')
        if not f:
            return self.cleaned_data.get(name, '')
        if f.size > MAX_TEMPLATE_BYTES:
            raise forms.ValidationError(f'{f.name} exceeds {MAX_TEMPLATE_BYTES} bytes')
        try:
            return f.read().decode()
        except UnicodeDecodeError:
            raise forms.ValidationError(f'{f.name} is not UTF-8') from None

    def clean(self):
        data = super().clean()
        for name in ('md', 'html'):
            try:
                data[name] = self._upload(name)
            except forms.ValidationError as exc:
                self.add_error(f'{name}_file', exc)
                continue
            if not data[name].strip():
                self.add_error(name, 'Write or upload report.' + name)
        return data


def _may_sample(request):
    return request.user.has_perm('runs.view_run')


def _runs(request):
    if not request.user.has_perm('runs.view_run'):
        return []
    return list(Run.objects.order_by('-pk')[:PREVIEW_RUNS])


def _page(request, form, title, tid, status=200):
    return TemplateResponse(request, 'reports/template_edit.html', {
        'form': form, 'title': title, 'tid': tid, 'back': reverse('reports:templates'),
        'may_preview': request.user.has_perm('runs.view_run')}, status=status)


def _preview(request, form, d):
    need(request, 'runs.view_run')
    run = Run.objects.filter(pk=d['run']).first() if d['run'] else None
    if run is None:
        form.add_error('run', 'Choose a run to preview with.')
        return None
    files = library.preview(library.check(d['id'], d['version'], d['md'], d['html']), run)
    if request.POST.get('action') == 'preview-md':
        response = HttpResponse(files['report.md'], content_type='text/plain; charset=utf-8')
        response['Content-Security-Policy'] = "default-src 'none'; sandbox"
        response['X-Content-Type-Options'] = 'nosniff'
        response['Cache-Control'] = 'no-store'
        return response
    return inline_html(files['report.html'])


@member
def template_list(request):
    need(request, PERM)
    return TemplateResponse(request, 'reports/templates.html', {
        'title': 'Report templates', 'builtin': f'{DEFAULT_ID}@v{DEFAULT_VERSION}', 'rows': library.entries()})


@member
def template_edit(request, tid=None):
    need(request, PERM)
    editing = tid is not None
    try:
        initial = library.read(tid) if editing else {**library.builtin(), 'id': ''}
    except ReportError as exc:
        messages.error(request, str(exc))
        return redirect('reports:templates')
    title = f'Template {tid}' if editing else 'New report template'
    form = TemplateForm(request.POST or None, request.FILES or None, initial=initial, editing=editing,
                        runs=_runs(request))
    if request.method != 'POST' or not form.is_valid():
        return _page(request, form, title, tid, status=400 if request.method == 'POST' else 200)
    d = form.cleaned_data
    action = request.POST.get('action', 'save')
    try:
        if action in ('preview', 'preview-md'):
            if (response := _preview(request, form, d)) is not None:
                return response
        elif action == 'check':
            library.check(d['id'], d['version'], d['md'], d['html'], sample=_may_sample(request))
            messages.success(request, 'Both templates compile and render with the newest run.' if _may_sample(request)
                             else 'Both templates compile.')
        else:
            library.save(request.user.get_username(), d['id'], d['version'], d['md'], d['html'], new=not editing,
                         sample=_may_sample(request))
            messages.success(request, f'Saved {d["id"]}@v{d["version"]}. It is offered when publishing a report.')
            return redirect('reports:templates')
    except OutcomeNotLogged as exc:
        messages.warning(request, str(exc))
        return redirect('reports:templates')
    except (ReportError, AuditError, OSError) as exc:
        form.add_error(None, str(exc))
    return _page(request, form, title, tid, status=200 if form.is_valid() else 400)


@member
def template_delete(request, tid):
    need(request, PERM)
    form = forms.Form(request.POST if request.method == 'POST' else None)
    back = reverse('reports:templates')
    if request.method == 'POST' and form.is_valid():
        try:
            library.delete(request.user.get_username(), tid)
            messages.success(request, f'Deleted template {tid}.')
            return redirect(back)
        except OutcomeNotLogged as exc:
            messages.warning(request, str(exc))
            return redirect(back)
        except (ReportError, AuditError, OSError) as exc:
            form.add_error(None, str(exc))
    return form_page(request, form, 'Delete report template', subject=tid, back=back, submit='Delete template',
                     danger=True, intro='Reports already published with it keep their files and their recorded '
                                        'template name. It is no longer offered when publishing.')


class ClassificationForm(forms.Form):
    data = forms.CharField(label='classification.json', strip=False, max_length=classify.MAX_FILE_BYTES,
                           widget=forms.Textarea(attrs={'rows': 28, 'class': 'mono', 'spellcheck': 'false'}))

    def clean_data(self):
        try:
            return classify.validate(json.loads(self.cleaned_data['data']))
        except json.JSONDecodeError as exc:
            raise forms.ValidationError(f'not valid JSON: {exc}') from None
        except RecursionError:
            raise forms.ValidationError('the JSON is nested too deeply') from None
        except ValueError as exc:
            raise forms.ValidationError(str(exc)) from None


@member
def classification(request):
    need(request, PERM)
    back = reverse('reports:templates')
    custom = classify.path().exists()
    try:
        current = classify.active()
    except ValueError as exc:
        messages.error(request, f'classification.json cannot be used: {exc}')
        current = classify.builtin()
    reset = request.method == 'POST' and request.POST.get('action') == 'reset'
    form = ClassificationForm(None if reset else request.POST or None,
                              initial={'data': json.dumps(current, ensure_ascii=False, indent=2)})
    if request.method == 'POST' and (reset or form.is_valid()):
        try:
            if reset:
                library.reset_classification(request.user.get_username())
                messages.success(request, 'Back to the built-in rules and categories.')
            else:
                library.save_classification(request.user.get_username(), form.cleaned_data['data'])
                messages.success(request, 'Saved the classification. New reports and triage use it.')
            return redirect('reports:classification')
        except OutcomeNotLogged as exc:
            messages.warning(request, str(exc))
            return redirect('reports:classification')
        except (ReportError, AuditError, OSError) as exc:
            if reset:
                messages.error(request, str(exc))
                return redirect('reports:classification')
            form.add_error(None, str(exc))
    return TemplateResponse(request, 'reports/classification.html', {
        'title': 'Classification', 'form': form, 'back': back, 'custom': custom},
        status=400 if request.method == 'POST' else 200)
