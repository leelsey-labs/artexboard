# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django import forms

from .flow import check_code, device

NO_AUTOFILL = {'autocapitalize': 'none', 'autocorrect': 'off', 'spellcheck': 'false'}


class LoginForm(forms.Form):
    username = forms.CharField(max_length=150, widget=forms.TextInput(
        attrs={'autocomplete': 'username', 'autofocus': True, **NO_AUTOFILL}))
    password = forms.CharField(strip=False, max_length=4096, widget=forms.PasswordInput(
        attrs={'autocomplete': 'current-password'}))


class CodeForm(forms.Form):
    code = forms.CharField(label='Authentication code', max_length=32, help_text='Six digits from your '
                           'authenticator app, or one of your recovery codes.', widget=forms.TextInput(
                               attrs={'autocomplete': 'one-time-code', 'autofocus': True, 'class': 'code-field',
                                      **NO_AUTOFILL}))


class EnrolForm(forms.Form):
    code = forms.CharField(label='Code from the app', max_length=16, widget=forms.TextInput(
        attrs={'autocomplete': 'one-time-code', 'inputmode': 'numeric', 'class': 'code-field', **NO_AUTOFILL}))


class Confirm:
    """Proof that the person at the keyboard is the account holder, before a change to how they sign in: the
    current password, or a code from their authenticator when the account has no password. requires_proof refuses
    an account with neither; a first authenticator for a single sign-on account is set up without one."""

    requires_proof = False

    def __init__(self, user, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        if user.has_usable_password():
            self.fields['current_password'] = forms.CharField(
                label='Current password', strip=False, max_length=4096,
                widget=forms.PasswordInput(attrs={'autocomplete': 'current-password'}))
        elif device(user):
            self.fields['current_code'] = forms.CharField(
                label='Code from your current authenticator', max_length=16,
                widget=forms.TextInput(attrs={'autocomplete': 'one-time-code', 'inputmode': 'numeric',
                                              'class': 'code-field', **NO_AUTOFILL}))

    def clean(self):
        data = super().clean()
        if self.requires_proof and not ({'current_password', 'current_code'} & set(self.fields)):
            raise forms.ValidationError('Your account has no password or authenticator to confirm with; set one '
                                        'up first.')
        if 'current_password' in self.fields and not self.user.check_password(data.get('current_password') or ''):
            raise forms.ValidationError('That is not your current password.')
        if 'current_code' in self.fields and not check_code(self.user, data.get('current_code'), recovery=False):
            raise forms.ValidationError('That code is not valid.')
        return data


class ConfirmForm(Confirm, forms.Form):
    pass


class EnrolConfirmForm(Confirm, EnrolForm):
    """Enrolment by a signed-in user, who also proves it is them."""
