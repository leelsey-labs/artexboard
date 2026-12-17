# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.contrib import admin, messages
from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.contrib.auth.admin import GroupAdmin, UserAdmin
from django.contrib.auth.models import Group
from django.db import router, transaction

from audit.log import AuditError, Log
from config.admin import PlainTitle
from core.text import line

from .flow import reset_second_factor, unlink_sso
from .models import LoginFailure

User = get_user_model()


class AuditedAdmin:
    """Account changes made here go to the audit log under the person who made them. The admin writes them in
    the same transaction as the change, and deletions before it, so a change that cannot be recorded fails."""

    def _audit(self, request, verb, objects, message=''):
        if isinstance(message, list):
            message = LogEntry(change_message=json.dumps(message)).get_change_message()
        log = Log(request.user.get_username())
        for obj in objects:
            log.write(f'admin.{self.model._meta.model_name}.{verb}', line(str(obj), 150), 'ok',
                      detail={'change': line(str(message), 500)} if message else None)

    def log_addition(self, request, obj, message):
        self._audit(request, 'add', [obj], message)
        return super().log_addition(request, obj, message)

    def log_change(self, request, obj, message):
        self._audit(request, 'change', [obj], message)
        return super().log_change(request, obj, message)

    def log_deletions(self, request, queryset):
        self._audit(request, 'delete', list(queryset))
        return super().log_deletions(request, queryset)


admin.site.unregister(User)
admin.site.unregister(Group)


@admin.register(User)
class BoardUserAdmin(AuditedAdmin, PlainTitle, UserAdmin):
    list_display = ('username', 'email', 'first_name', 'last_name', 'is_staff', 'two_step', 'last_login')
    readonly_fields = ('two_step', 'single_sign_on')
    fieldsets = UserAdmin.fieldsets + (('Sign-in', {'fields': ('two_step', 'single_sign_on')}),)
    actions = ['reset_two_step', 'unlink_single_sign_on']

    # Only a superuser grants rights or changes a superuser: otherwise changing users would be enough to become one,
    # and a new password or a reset two-step would take a superuser's account.
    PRIVILEGE_FIELDS = ('is_superuser', 'groups', 'user_permissions')

    def get_queryset(self, request):
        return super().get_queryset(request).select_related('totp')

    def get_readonly_fields(self, request, obj=None):
        fields = super().get_readonly_fields(request, obj)
        return fields if request.user.is_superuser else (*fields, *self.PRIVILEGE_FIELDS)

    def has_change_permission(self, request, obj=None):
        if obj is not None and obj.is_superuser and not request.user.is_superuser:
            return False
        return super().has_change_permission(request, obj)

    def has_delete_permission(self, request, obj=None):
        if obj is not None and obj.is_superuser and not request.user.is_superuser:
            return False
        return super().has_delete_permission(request, obj)

    def user_change_password(self, request, id, form_url=''):
        # Django saves the password before logging the change and outside a transaction.
        with transaction.atomic(using=router.db_for_write(self.model)):
            return super().user_change_password(request, id, form_url)

    @admin.display(description='Two-step')
    def two_step(self, obj):
        dev = getattr(obj, 'totp', None) if obj.pk else None
        return 'not set up' if dev is None else 'authenticator'

    @admin.display(description='Single sign-on')
    def single_sign_on(self, obj):
        identities = obj.identities.order_by('linked_at') if obj.pk else []
        return ', '.join(str(i) for i in identities) or '–'

    def _each(self, request, queryset, fn):
        """fn(actor, user) for each user, stopping at the first change that cannot be audited. The count done, or
        None after a failure."""
        done = 0
        if not request.user.is_superuser:
            queryset = queryset.filter(is_superuser=False)
        for user in queryset:
            try:
                fn(request.user.get_username(), user)
            except AuditError as exc:
                self.message_user(request, line(str(exc), 300), messages.ERROR)
                return None
            done += 1
        return done

    @admin.action(description='Reset two-step verification for selected users', permissions=['change'])
    def reset_two_step(self, request, queryset):
        done = self._each(request, queryset, reset_second_factor)
        if done is not None:
            self.message_user(request, f'Reset two-step verification for {done} user{"s" if done != 1 else ""}. '
                              'They set up a new authenticator at their next sign-in.', messages.SUCCESS)

    @admin.action(description='Unlink single sign-on for selected users', permissions=['change'])
    def unlink_single_sign_on(self, request, queryset):
        done = self._each(request, queryset.filter(identities__isnull=False).distinct(), unlink_sso)
        if done is not None:
            self.message_user(request, f'Unlinked single sign-on for {done} user{"s" if done != 1 else ""}. '
                              'Their next provider sign-in is matched to an account afresh.', messages.SUCCESS)


@admin.register(Group)
class BoardGroupAdmin(AuditedAdmin, PlainTitle, GroupAdmin):
    def get_readonly_fields(self, request, obj=None):
        fields = super().get_readonly_fields(request, obj)
        return fields if request.user.is_superuser else (*fields, 'permissions')


@admin.register(LoginFailure)
class LoginFailureAdmin(AuditedAdmin, PlainTitle, admin.ModelAdmin):
    """Failures inside the lockout window. Deleting them lifts a lockout early."""

    list_display = ('at', 'kind', 'username', 'ip')
    list_filter = ('kind',)
    search_fields = ('username', 'ip')
    date_hierarchy = None

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
