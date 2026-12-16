# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django import forms

from core.text import has_control

from .models import Engagement

WHEN = forms.DateTimeInput(attrs={'type': 'datetime-local'}, format='%Y-%m-%dT%H:%M')


class EngagementForm(forms.ModelForm):
    authorisation = forms.FileField(required=False, help_text='The signed authorisation or rules of engagement. Its '
                                    'SHA-256 is recorded; runs need one on file.')

    class Meta:
        model = Engagement
        fields = ['slug', 'name', 'client', 'starts_at', 'ends_at', 'scope', 'exclusions', 'authorised_by',
                  'contact', 'notes']
        widgets = {'starts_at': WHEN, 'ends_at': WHEN, 'scope': forms.Textarea(attrs={'rows': 6, 'class': 'mono'}),
                   'exclusions': forms.Textarea(attrs={'rows': 4, 'class': 'mono'}),
                   'contact': forms.Textarea(attrs={'rows': 2}), 'notes': forms.Textarea(attrs={'rows': 3})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            self.fields['slug'].disabled = True
            self.fields['slug'].help_text = 'Runs name the engagement by this; it cannot change.'
        for name in ('starts_at', 'ends_at'):
            self.fields[name].input_formats = ['%Y-%m-%dT%H:%M']

    def clean(self):
        data = super().clean()
        for name in ('slug', 'name', 'client', 'authorised_by'):
            if has_control(data.get(name) or ''):
                self.add_error(name, 'Remove control characters.')
        return data
