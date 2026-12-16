# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.contrib import admin
from django.urls import reverse
from django.utils.html import format_html, format_html_join

from config.admin import PlainTitle
from core import ui

from .models import Report


@admin.register(Report)
class ReportAdmin(PlainTitle, admin.ModelAdmin):
    list_display = ('report_id', 'kind_badge', 'run_link', 'generated_by', 'generated', 'downloads')
    list_filter = ('kind', 'run__engagement')
    search_fields = ('report_id', 'run__key')
    fields = ('downloads', 'run', 'report_id', 'kind', 'template', 'data_sha256', 'baseline', 'gate_failures',
              'files', 'generated_by', 'generated_at')
    readonly_fields = fields

    @admin.display(description='Kind', ordering='kind')
    def kind_badge(self, obj):
        return ui.badge(obj.kind, 'green' if obj.kind == 'final' else 'quiet')

    @admin.display(description='Run')
    def run_link(self, obj):
        return format_html('<a class="ab-id" href="{}">{}</a><div class="ab-quiet">{}</div>',
                           reverse('admin:runs_run_change', args=[obj.run_id]), obj.run.key, obj.run.engagement)

    @admin.display(description='Generated', ordering='generated_at')
    def generated(self, obj):
        return ui.ago(obj.generated_at)

    @admin.display(description='Download')
    def downloads(self, obj):
        names = [n for n in ('report.html', 'report.md', 'report.json') if n in (obj.files or {})] + ['manifest.json']
        return format_html('<span class="ab-actions" style="margin:0">{}</span>', format_html_join(
            '', '<a class="ab-btn" href="{}">{}</a>', ((reverse('reports:download', args=[obj.pk, n]), n) for n in names)))

    def get_queryset(self, request):
        return super().get_queryset(request).select_related('run')


    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
