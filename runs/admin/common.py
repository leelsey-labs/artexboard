# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.template.response import TemplateResponse

from artex.client import ArtexError
from config.admin import PlainTitle
from audit.log import AuditError, OutcomeNotLogged
from core.text import clean, line

from .. import services

FAILURES = (ArtexError, AuditError, services.ServiceError, ValueError, OSError)
MAX_SHOWN = 4000
SEVERITY_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}


def actor(request):
    return request.user.get_username()


def need(request, perm):
    if not request.user.has_perm(f'runs.{perm}'):
        raise PermissionDenied


def fail(request, exc):
    # The action took effect; only its audit outcome is missing, so the operator must not repeat it.
    level = messages.WARNING if isinstance(exc, OutcomeNotLogged) else messages.ERROR
    messages.add_message(request, level, line(str(exc), 512))


def pretty(value):
    """Indented JSON for display; the template escapes it."""
    return clean(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)) if value not in (None, '', {}, []) else ''


def form_page(request, admin_site, form, title, *, subject='', back='', intro='', quote='', quote_label='',
              submit='Save', danger=False, facts=None):
    """One form with the context the decision needs: what it acts on, and what it will do."""
    ctx = {**admin_site.each_context(request), 'form': form, 'title': title, 'subject': subject, 'back': back,
           'intro': intro, 'quote': quote, 'quote_label': quote_label, 'submit': submit, 'danger': danger,
           'facts': facts or []}
    return TemplateResponse(request, 'admin/runs/form.html', ctx)


class ReadOnlyMixin(PlainTitle):
    """Records mirror ARTEX and feed reports: they change only through audited services, and are never deleted
    here (a lost finding would slip past the quality gate, a lost run past exactly-once submission)."""

    def has_add_permission(self, request, obj=None):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


__all__ = ['FAILURES', 'MAX_SHOWN', 'OutcomeNotLogged', 'ReadOnlyMixin', 'actor', 'fail', 'form_page', 'need',
           'pretty']
