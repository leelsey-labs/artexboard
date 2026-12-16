# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The Django admin keeps accounts only: users, groups and sign-in failures. Everything else is on the board's
own pages, and the admin signs in, out and changes passwords through them."""

from django.contrib import admin
from django.contrib.auth import REDIRECT_FIELD_NAME
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.http import urlencode


class BoardAdminSite(admin.AdminSite):
    site_header = site_title = 'artexboard admin'
    index_title = 'Accounts'
    site_url = '/'

    def login(self, request, extra_context=None):
        nxt = request.GET.get(REDIRECT_FIELD_NAME) or reverse('admin:index', current_app=self.name)
        return redirect(f'{reverse("accounts:login")}?{urlencode({REDIRECT_FIELD_NAME: nxt})}')

    def logout(self, request, extra_context=None):
        from accounts.views import logout_view
        return logout_view(request)

    def password_change(self, request, extra_context=None):
        return redirect('accounts:password')


class PlainTitle:
    """Lists titled by what they hold ("Users"), not by Django's "Select user to change"."""

    def changelist_view(self, request, extra_context=None):
        title = self.model._meta.verbose_name_plural.capitalize()
        return super().changelist_view(request, {'title': title, **(extra_context or {})})
