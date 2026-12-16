# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The ARTEX connection page: where the board finds ARTEX, its first password, and the server versions writes are
allowed against."""

from django.contrib import messages
from django.http import HttpResponseBadRequest
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_POST

from core.access import member, need
from core.pages import form_page
from core.text import line
from runs.views.common import FAILURES, actor, fail

from . import connection
from .forms import AddressForm, InitForm, PasswordForm
from .models import Connection

VIEW = ('artex.view_connection', 'artex.manage_connection')
MANAGE = 'artex.manage_connection'


@member
def status(request):
    need(request, *VIEW)
    st = connection.status()
    return TemplateResponse(request, 'artex/connection.html', {
        'title': 'ARTEX connection', 'st': st, 'board': st['source'] == connection.BOARD,
        'row': Connection.objects.filter(pk=1).first(), 'can_manage': request.user.has_perm(MANAGE),
        'version_allowed': bool(st['version']) and st['version'] in st['allowed']})


def _form(request, form_class, title, submit, intro, save, facts=None):
    need(request, MANAGE)
    form = form_class(request.POST if request.method == 'POST' else None,
                      initial={'url': connection.in_use()[1]} if form_class is AddressForm else None)
    if form.is_valid():
        try:
            messages.success(request, save(actor(request), form.cleaned_data))
            return redirect('artex:connection')
        except FAILURES as exc:
            form.add_error(None, line(str(exc), 512))
    return form_page(request, form, title, subject='ARTEX connection', back=reverse('artex:connection'),
                     intro=intro, submit=submit, facts=facts)


@member
@sensitive_post_parameters('password')
@sensitive_variables()
def address(request):
    source, url = connection.in_use()

    def save(who, d):
        return f'ARTEX address set to {connection.set_address(who, d["url"], d["password"])}.'
    return _form(request, AddressForm, 'Set the ARTEX address', 'Save address',
                 'Once an address is saved here the board stops reading ARTEXBOARD_ARTEX_URL, _PASSWORD and '
                 '_ALLOWED_VERSIONS from its environment. The password is kept in a file in the data directory '
                 'that only the board can read, and only for the address it was saved for. A new address starts '
                 'with no allowed versions, since it may be another ARTEX.', save,
                 facts=[('In use', f'{url or "none"} (from the {source})')])


@member
@sensitive_post_parameters('setup_token', 'password')
@sensitive_variables()
def init(request):
    def save(who, d):
        connection.initialise(who, d['setup_token'], d['password'])
        return 'ARTEX has its password, and the board has saved it.'
    return _form(request, InitForm, 'Set up ARTEX', 'Set password',
                 'For an ARTEX that has never had a password. The board sets it and saves it, so the ARTEX console '
                 'then needs it too: enter your own if you also use the console.', save)


@member
@sensitive_post_parameters('password')
@sensitive_variables()
def password(request):
    def save(who, d):
        connection.set_password(who, d['password'])
        return 'Saved the ARTEX password.'
    return _form(request, PasswordForm, 'Save the ARTEX password', 'Save password',
                 'For an ARTEX that already has a password, such as after its password was changed.', save)


@member
@require_POST
def versions(request):
    need(request, MANAGE)
    action = request.POST.get('action')
    if action not in ('allow', 'remove'):
        return HttpResponseBadRequest('unknown action')
    try:
        if action == 'allow':
            v = connection.allow_version(actor(request))
            messages.success(request, f'Writes are allowed against ARTEX {v}.')
        else:
            v = request.POST.get('version', '')
            connection.remove_version(actor(request), v)
            messages.success(request, f'Writes are no longer allowed against ARTEX {line(v, 64)}.')
    except FAILURES as exc:
        fail(request, exc)
    return redirect('artex:connection')
