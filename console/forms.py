# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django import forms

from accounts.forms import Confirm
from core.text import has_control

from .gate import MAX_REASON

MAX_JSON = 512 << 10


def text_field(label, max_length, required=True, help_text='', rows=0):
    widget = forms.Textarea(attrs={'rows': rows}) if rows else forms.TextInput()
    return forms.CharField(label=label, max_length=max_length, required=required, help_text=help_text, widget=widget)


class Plain(forms.Form):
    """Rejects control characters in every text field."""

    multiline = ()

    def clean(self):
        data = super().clean()
        for name, value in data.items():
            if isinstance(value, str) and has_control(value, allow='\n\t' if name in self.multiline else ''):
                self.add_error(name, 'Remove control characters.')
        return data


class ConfirmForm(forms.Form):
    """A form with no fields: the button is the decision."""


class WeakenForm(Confirm, Plain):
    """A change that turns off or loosens an approval guardrail: the reason is recorded in the audit log, and the
    current password proves the person at the keyboard holds the account."""

    requires_proof = True
    reason = text_field('Reason', MAX_REASON, help_text='Recorded in the audit log with your name.', rows=3)


class JSONForm(forms.Form):
    """Raw JSON for settings that have no form of their own. kind is dict or list."""

    data = forms.CharField(label='JSON', widget=forms.Textarea(attrs={'rows': 18, 'class': 'mono'}),
                           max_length=MAX_JSON)

    def __init__(self, *args, kind=dict, **kwargs):
        super().__init__(*args, **kwargs)
        self.kind = kind

    def clean_data(self):
        try:
            value = json.loads(self.cleaned_data['data'])
        except ValueError as exc:
            raise forms.ValidationError(f'Not valid JSON: {exc}') from None
        if not isinstance(value, self.kind):
            raise forms.ValidationError(f'Expected a JSON {"object" if self.kind is dict else "array"}.')
        return value


def as_json(value):
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)
