# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.test.runner import DiscoverRunner
from django.test.utils import override_settings


class Runner(DiscoverRunner):
    """The test client speaks plain HTTP, so the HTTPS redirect that production defaults to is turned off for
    tests, and most tests sign in with force_login, so two-step verification is off unless a test turns it on.
    Tests then give the same result with or without a development .env."""

    def setup_test_environment(self, **kwargs):
        super().setup_test_environment(**kwargs)
        self._plain_http = override_settings(SECURE_SSL_REDIRECT=False, REQUIRE_2FA=False, OIDC_ISSUER='',
                                             EMAIL_HOST='', PASSWORD_LOGIN=True)
        self._plain_http.enable()

    def teardown_test_environment(self, **kwargs):
        self._plain_http.disable()
        super().teardown_test_environment(**kwargs)
