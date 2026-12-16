# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The ARTEX connection page: where the board finds ARTEX, its first password, and the server versions writes are
allowed against."""

from django.contrib import admin, messages
from django.core.exceptions import PermissionDenied
from django.http import HttpResponseBadRequest, HttpResponseNotAllowed
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import path, reverse
from django.utils.decorators import method_decorator
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables

from core.text import line
from runs.admin.common import FAILURES, actor, fail, form_page

from . import connection
from .forms import AddressForm, InitForm, PasswordForm
from .models import Connection


@admin.register(Connection)
class ConnectionAdmin(admin.ModelAdmin):
    def has_view_permission(self, request, obj=None):
        return request.user.has_perm('artex.view_connection') or self.has_change_permission(request)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return request.user.has_perm('artex.manage_connection')

    def has_delete_permission(self, request, obj=None):
        return False

    def get_urls(self):
        view = self.admin_site.admin_view
        return [
            path('', view(self.status_view), name='artex_connection_changelist'),
            path('address/', view(self.address_view), name='artex_connection_address'),
            path('init/', view(self.init_view), name='artex_connection_init'),
            path('password/', view(self.password_view), name='artex_connection_password'),
            path('versions/', view(self.versions_view), name='artex_connection_versions'),
        ]

    def _need(self, request, manage=True):
        if not (self.has_change_permission(request) if manage else self.has_view_permission(request)):
            raise PermissionDenied

    def _back(self):
        return reverse('admin:artex_connection_changelist')

    def status_view(self, request, extra_context=None):
        self._need(request, manage=False)
        st = connection.status()
        row = Connection.objects.filter(pk=1).first()
        ctx = {
            **self.admin_site.each_context(request), 'title': 'ARTEX connection', 'st': st,
            'board': st['source'] == connection.BOARD, 'row': row, 'opts': self.model._meta,
            'can_manage': self.has_change_permission(request),
            'version_allowed': bool(st['version']) and st['version'] in st['allowed'],
        }
        return TemplateResponse(request, 'admin/artex/connection.html', ctx)

    def _form(self, request, form_class, title, submit, intro, save, facts=None):
        self._need(request)
        form = form_class(request.POST if request.method == 'POST' else None,
                          initial={'url': connection.in_use()[1]} if form_class is AddressForm else None)
        if form.is_valid():
            try:
                messages.success(request, save(actor(request), form.cleaned_data))
                return redirect(self._back())
            except FAILURES as exc:
                form.add_error(None, line(str(exc), 512))
        return form_page(request, self.admin_site, form, title, subject='ARTEX connection', back=self._back(),
                         intro=intro, submit=submit, facts=facts)

    @method_decorator(sensitive_post_parameters('password'))
    @method_decorator(sensitive_variables())
    def address_view(self, request):
        source, url = connection.in_use()
        intro = ('Once an address is saved here the board stops reading ARTEXBOARD_ARTEX_URL, _PASSWORD and '
                 '_ALLOWED_VERSIONS from its environment. The password is kept in a file in the data directory '
                 'that only the board can read, and only for the address it was saved for. A new address starts '
                 'with no allowed versions, since it may be another ARTEX.')

        def save(who, d):
            origin = connection.set_address(who, d['url'], d['password'])
            return f'ARTEX address set to {origin}.'
        return self._form(request, AddressForm, 'Set the ARTEX address', 'Save address', intro, save,
                          facts=[('In use', f'{url or "none"} (from the {source})')])

    @method_decorator(sensitive_post_parameters('setup_token', 'password'))
    @method_decorator(sensitive_variables())
    def init_view(self, request):
        intro = ('For an ARTEX that has never had a password. The board sets it and saves it, so the ARTEX console '
                 'then needs it too: enter your own if you also use the console.')

        def save(who, d):
            connection.initialise(who, d['setup_token'], d['password'])
            return 'ARTEX has its password, and the board has saved it.'
        return self._form(request, InitForm, 'Set up ARTEX', 'Set password', intro, save)

    @method_decorator(sensitive_post_parameters('password'))
    @method_decorator(sensitive_variables())
    def password_view(self, request):
        def save(who, d):
            connection.set_password(who, d['password'])
            return 'Saved the ARTEX password.'
        return self._form(request, PasswordForm, 'Save the ARTEX password', 'Save password',
                          'For an ARTEX that already has a password, such as after its password was changed.', save)

    def versions_view(self, request):
        if request.method != 'POST':
            return HttpResponseNotAllowed(['POST'])
        self._need(request)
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
        return redirect(self._back())
