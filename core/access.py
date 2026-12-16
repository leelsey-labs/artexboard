# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Who may open the board's pages. Signing in needs an active staff account (see accounts.views); every page
checks that again, so an account turned off meanwhile loses access at its next request."""

from functools import wraps

from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied
from django.views.decorators.cache import never_cache


def may_use(user):
    return user.is_authenticated and user.is_active and user.is_staff


def may_administer(user):
    """Whether the Django admin, which keeps only accounts, has anything for this user."""
    return may_use(user) and (user.is_superuser or user.has_module_perms('auth') or user.has_module_perms('accounts'))


def member(view):
    """A page of the board: signed in, with an account that may use it. Never cached, as the admin's pages."""
    @wraps(view)
    def wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return redirect_to_login(request.get_full_path())
        if not may_use(request.user):
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return never_cache(wrapped)


def need(request, *perms):
    """Refuse unless the user has one of perms (full names, such as runs.start_run)."""
    if not any(request.user.has_perm(p) for p in perms):
        raise PermissionDenied
