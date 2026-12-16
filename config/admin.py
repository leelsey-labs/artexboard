# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.contrib import admin

# Work order rather than alphabetical: what operators open most comes first.
APP_ORDER = ('runs', 'reports', 'scheduler', 'llm', 'artex', 'auth')
MODEL_ORDER = {'runs': ('Run', 'Question', 'Finding', 'CheckProfile')}


class BoardAdminSite(admin.AdminSite):
    site_header = site_title = 'artexboard'
    index_title = 'Operations'
    site_url = None  # the site is the admin; a "View site" link would only loop back
    logout_template = 'accounts/logged_out.html'

    def login(self, request, extra_context=None):
        from accounts.views import login_view
        return login_view(request)

    def password_change(self, request, extra_context=None):
        """Django's own view, with the change recorded in the audit log."""
        from django.contrib.admin.forms import AdminPasswordChangeForm
        from django.urls import reverse

        from accounts.account import PasswordChange
        request.current_app = self.name
        return PasswordChange.as_view(
            form_class=self.password_change_form or AdminPasswordChangeForm,
            success_url=reverse('admin:password_change_done', current_app=self.name),
            extra_context={**self.each_context(request), **(extra_context or {})})(request)

    def get_app_list(self, request, app_label=None):
        apps = super().get_app_list(request, app_label)
        rank = {label: i for i, label in enumerate(APP_ORDER)}
        apps.sort(key=lambda a: rank.get(a['app_label'], len(rank)))
        for a in apps:
            order = MODEL_ORDER.get(a['app_label'])
            if order:
                a['models'].sort(key=lambda m: order.index(m['object_name']) if m['object_name'] in order else 99)
        return apps


class PlainTitle:
    """Lists titled by what they hold ("Runs"), not by Django's "Select run to change"."""

    def changelist_view(self, request, extra_context=None):
        title = self.model._meta.verbose_name_plural.capitalize()
        return super().changelist_view(request, {'title': title, **(extra_context or {})})
