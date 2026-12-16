# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.conf import settings
from django.contrib.auth import logout
from django.contrib.auth.views import redirect_to_login

from .flow import METHOD, STAMP, has_second_factor, two_step_stamp


class SecondFactorMiddleware:
    """While two-step verification is required, a session that signed in without it (one from before the
    requirement, say) is signed out and sent to sign in again. So is a session from before its user's
    authenticator or recovery codes changed: a reset for a lost phone ends the sessions it was used in."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            if settings.REQUIRE_2FA and not has_second_factor(request.session.get(METHOD)):
                return self._out(request)
            stamp = two_step_stamp(request.user)
            held = request.session.setdefault(STAMP, stamp)  # a session from before stamps takes the current one
            if held != stamp:
                return self._out(request)
        return self.get_response(request)

    @staticmethod
    def _out(request):
        logout(request)
        return redirect_to_login(request.get_full_path())
