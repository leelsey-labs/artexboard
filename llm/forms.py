# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import urllib.parse

from django import forms

from core.text import has_control

from .service import FORMATS

THINKING = ('', 'disabled', 'enabled')
EFFORT = ('', 'low', 'medium', 'high', 'xhigh', 'max')


def _plain(value, name):
    if has_control(value):
        raise forms.ValidationError(f'{name} must not contain control characters.')
    return value


class ProfileForm(forms.Form):
    name = forms.CharField(max_length=100, help_text='Check profiles pin LLMs by this name.')
    format = forms.ChoiceField(choices=[(f, f) for f in FORMATS], help_text='The API the provider speaks.')
    model = forms.CharField(max_length=200)
    base_url = forms.CharField(required=False, max_length=2048, label='Base URL',
                               help_text="Blank uses the provider's own endpoint.")
    api_key = forms.CharField(
        required=False, max_length=4096, label='API key',
        widget=forms.PasswordInput(render_value=False, attrs={'autocomplete': 'new-password', 'spellcheck': 'false'}),
        help_text='Sent to ARTEX, which stores it encrypted; artexboard keeps no copy. Leave blank to keep the stored '
                  'key. ARTEX asks for it again when the format or base URL changes.')
    priority = forms.IntegerField(initial=0, min_value=-1000, max_value=1000,
                                  help_text='Higher is tried first when the pool fails over; the active profile '
                                            'always leads.')
    pool_exclude = forms.BooleanField(required=False, label='Keep out of the failover pool',
                                      help_text='A check profile can still pin it.')
    streaming = forms.BooleanField(required=False, initial=True,
                                   help_text='Turn off for gateways that break streamed replies.')
    context_window_k = forms.IntegerField(initial=0, min_value=0, max_value=1000, label='Context window (K tokens)',
                                          help_text="0 uses ARTEX's 200K default.")
    max_tokens = forms.IntegerField(initial=0, min_value=0, max_value=1_000_000, label='Reply cap (tokens)',
                                    help_text='0 sends no cap.')
    thinking_type = forms.ChoiceField(required=False, label='Thinking',
                                      choices=[(t, t or 'not sent') for t in THINKING])
    reasoning_effort = forms.ChoiceField(required=False, choices=[(e, e or 'not sent') for e in EFFORT])

    def clean_name(self):
        return _plain(self.cleaned_data['name'], 'The name')

    def clean_model(self):
        return _plain(self.cleaned_data['model'], 'The model')

    def clean_base_url(self):
        v = self.cleaned_data['base_url']
        if not v:
            return ''
        u = urllib.parse.urlsplit(v)
        if any(ch.isspace() for ch in v) or has_control(v) or u.scheme not in ('http', 'https') or not u.hostname \
                or u.username or u.password:
            raise forms.ValidationError('Enter an http(s) URL with a host and no credentials.')
        return v

    def clean_api_key(self):
        v = self.cleaned_data['api_key']
        if any(ch.isspace() for ch in v) or has_control(v):
            raise forms.ValidationError('An API key has no spaces or control characters.')
        return v

    def profile_fields(self):
        """What ARTEX takes back, without the key."""
        return {k: v for k, v in self.cleaned_data.items() if k != 'api_key'}

    @classmethod
    def initial_from(cls, profile):
        return {k: profile.get(k) for k in cls.base_fields if k != 'api_key' and profile.get(k) is not None}


class ConfirmForm(forms.Form):
    pass


class PoolForm(forms.Form):
    enabled = forms.BooleanField(required=False, label='Fail over to other profiles')
    bind_fallback = forms.BooleanField(required=False, label='Also fail over from pinned profiles')
