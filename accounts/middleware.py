# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.conf import settings
from django.contrib.auth import logout
from django.contrib.auth.views import redirect_to_login
from django.urls import reverse

from .flow import METHOD, has_second_factor


class SecondFactorMiddleware:
    """While two-step verification is required, a session that signed in without it (one from before the
    requirement, say) is signed out and sent to sign in again."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if (settings.REQUIRE_2FA and request.user.is_authenticated
                and not has_second_factor(request.session.get(METHOD))):
            logout(request)
            return redirect_to_login(request.get_full_path(), reverse('admin:login'))
        return self.get_response(request)
