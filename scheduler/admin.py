# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import datetime as dt

from django.contrib import admin
from django.utils.html import format_html

from audit.log import Log
from config.admin import PlainTitle
from core import ui

from .cron import parse_cron
from .models import Schedule
from .schedule import location


@admin.register(Schedule)
class ScheduleAdmin(PlainTitle, admin.ModelAdmin):
    """A schedule starts runs under the daemon's actor, so editing one needs the same right as starting a run, and
    every change is audited under the person who made it."""

    list_display = ('slug', 'engagement', 'profile', 'when', 'status', 'next_run', 'last', 'skipped')
    list_filter = ('enabled',)
    search_fields = ('slug', 'engagement', 'base_url')
    readonly_fields = ('last_slot', 'last_run', 'skipped')

    @admin.display(description='Cron', ordering='cron')
    def when(self, obj):
        return format_html('<span class="ab-id">{}</span> <span class="ab-quiet">{}</span>', obj.cron,
                           obj.timezone or 'UTC')

    @admin.display(description='Status', ordering='enabled')
    def status(self, obj):
        return ui.badge('enabled', 'green') if obj.enabled else ui.badge('disabled', 'quiet')

    @admin.display(description='Next run')
    def next_run(self, obj):
        if not obj.enabled:
            return '–'
        try:
            return ui.ago(parse_cron(obj.cron).next(dt.datetime.now(location(obj))))
        except ValueError:
            return ui.badge('invalid', 'red')

    @admin.display(description='Last run', ordering='last_slot')
    def last(self, obj):
        if not obj.last_run:
            return ui.ago(obj.last_slot)
        return format_html('{} <span class="ab-id">{}</span>', ui.ago(obj.last_slot), obj.last_run)

    @staticmethod
    def _may_start(request):
        return request.user.has_perm('runs.start_run')

    def has_add_permission(self, request):
        return super().has_add_permission(request) and self._may_start(request)

    def has_change_permission(self, request, obj=None):
        return super().has_change_permission(request, obj) and self._may_start(request)

    def has_delete_permission(self, request, obj=None):
        return super().has_delete_permission(request, obj) and self._may_start(request)

    @staticmethod
    def _detail(obj):
        return {'profile': str(obj.profile), 'cron': obj.cron, 'timezone': obj.timezone, 'enabled': obj.enabled,
                'base_url': obj.base_url, 'hosts': obj.hosts, 'root_domain': obj.root_domain,
                'engagement': obj.engagement}

    def save_model(self, request, obj, form, change):
        action = 'schedule.change' if change else 'schedule.create'
        Log(request.user.get_username()).do(action, obj.slug, self._detail(obj), lambda: obj.save())

    def delete_model(self, request, obj):
        Log(request.user.get_username()).do('schedule.delete', obj.slug, self._detail(obj), lambda: obj.delete())

    def delete_queryset(self, request, queryset):
        for obj in queryset:
            self.delete_model(request, obj)
