# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.contrib import admin

# Work order rather than alphabetical: what operators open most comes first.
APP_ORDER = ('runs', 'reports', 'scheduler', 'auth')
MODEL_ORDER = {'runs': ('Run', 'Question', 'Finding', 'CheckProfile')}


class BoardAdminSite(admin.AdminSite):
    site_header = site_title = 'artexboard'
    index_title = 'Operations'
    site_url = None  # the site is the admin; a "View site" link would only loop back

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
