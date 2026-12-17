# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django import forms

from artex.client import MAX_EXTEND_SECONDS, MAX_MESSAGE_RUNES, MAX_WAIVER_RUNES

from .models import CheckProfile


class StartRunForm(forms.Form):
    profile = forms.ModelChoiceField(CheckProfile.objects.all())
    base_url = forms.CharField(max_length=2048, label='Base URL')
    hosts = forms.CharField(required=False, help_text='One per line; defaults to the base URL host.',
                            widget=forms.Textarea(attrs={'rows': 3}))
    root_domain = forms.CharField(required=False, max_length=253)
    engagement = forms.CharField(max_length=64)
    run_key = forms.CharField(widget=forms.HiddenInput, required=False, max_length=32)

    def clean_hosts(self):
        return [h.strip() for h in self.cleaned_data['hosts'].splitlines() if h.strip()]


class ExtendForm(forms.Form):
    seconds = forms.IntegerField(min_value=1, max_value=MAX_EXTEND_SECONDS)


class StopForm(forms.Form):
    reason = forms.CharField(max_length=MAX_WAIVER_RUNES, help_text='Recorded on every waived goal in ARTEX.')
    resume = forms.BooleanField(required=False, help_text='Resume a paused task so it can wind down.')


class AnswerForm(forms.Form):
    message = forms.CharField(max_length=MAX_MESSAGE_RUNES, widget=forms.Textarea(attrs={'rows': 6}),
                              help_text='Only a hash and the length are kept in the audit log.')


class TriageForm(forms.Form):
    cvss = forms.CharField(required=False, max_length=200, label='CVSS v3.1 vector')
    cwe = forms.CharField(required=False, help_text='Comma-separated, such as CWE-89.')
    owasp = forms.CharField(required=False, help_text='Comma-separated, such as A03:2021.')
    clear_class = forms.BooleanField(required=False, label='Clear CWE/OWASP set at triage')
    category = forms.ChoiceField(required=False, help_text='Groups findings in reports. Categories are set under '
                                                            'Reports, Classification.')
    exclude = forms.TypedChoiceField(choices=[('', 'unchanged'), ('1', 'exclude'), ('0', 'include')],
                                     required=False, coerce=lambda v: v == '1', empty_value=None)
    note = forms.CharField(required=False, widget=forms.Textarea(attrs={'rows': 3}))
    due_at = forms.DateField(required=False, label='Fix due', widget=forms.DateInput(attrs={'type': 'date'}),
                             help_text='When the customer agreed to fix it by.')

    def __init__(self, *args, categories=(), current='', **kwargs):
        super().__init__(*args, **kwargs)
        names = list(categories)
        if current and current not in names:
            names.append(current)
        self.fields['category'].choices = [('', 'unchanged'), ('-', 'none'), *((n, n) for n in names)]

    def clean_category(self):
        value = self.cleaned_data['category']
        return None if value == '' else '' if value == '-' else value

    @staticmethod
    def _ids(value):
        return [x.strip() for x in value.split(',') if x.strip()]

    def clean_cwe(self):
        return self._ids(self.cleaned_data['cwe'])

    def clean_owasp(self):
        return self._ids(self.cleaned_data['owasp'])


class DecideForm(forms.Form):
    approval_id = forms.IntegerField(min_value=1)
    input_sha256 = forms.RegexField(r'^[0-9a-f]{64}$')
    decision = forms.ChoiceField(choices=[('allow', 'allow'), ('deny', 'deny')])
    run = forms.IntegerField(required=False, min_value=1)  # decided on this run's page, so go back there


class PublishForm(forms.Form):
    draft = forms.BooleanField(required=False, help_text='A draft skips the quality gate and is not audited.')
    baseline = forms.CharField(required=False, help_text='Run key of an earlier run of the same engagement.')
    template = forms.ChoiceField(required=False, help_text='Add or edit templates under Reports, Templates.')
    summary = forms.CharField(required=False, max_length=8000, widget=forms.Textarea(attrs={'rows': 6}),
                              label='Executive summary', help_text='Shown at the top of the report, as plain text.')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        from reports.render import available
        self.fields['template'].choices = available()
