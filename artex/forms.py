# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django import forms

from .connection import MAX_PASSWORD_BYTES, MIN_PASSWORD

SECRET = {'autocomplete': 'new-password', 'spellcheck': 'false'}


def _secret(label, help_text, required=False):
    return forms.CharField(label=label, required=required, max_length=200, strip=False, help_text=help_text,
                           widget=forms.PasswordInput(render_value=False, attrs=SECRET))


class AddressForm(forms.Form):
    url = forms.CharField(label='Address', max_length=200,
                          help_text='The origin of the ARTEX API, such as http://127.0.0.1:8787. Plain http is '
                                    'allowed only to this machine.')
    password = _secret('Password', 'The ARTEX console password, checked by signing in. Leave blank to keep the '
                                   'saved password; a new address without one drops it.')


class InitForm(forms.Form):
    setup_token = _secret('Setup token', 'Printed once in the ARTEX log when it starts without a password: docker '
                                         'compose logs artex | grep "Setup token".', required=True)
    password = _secret('Password', f'Leave blank and the board makes a strong one that only it knows. If you enter '
                                   f'one: {MIN_PASSWORD} characters to {MAX_PASSWORD_BYTES} bytes.')


class PasswordForm(forms.Form):
    password = _secret('Password', 'The ARTEX console password, checked by signing in before it is saved.',
                       required=True)
