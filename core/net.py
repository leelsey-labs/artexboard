# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Outbound HTTP shared by the ARTEX client and single sign-on."""

import ipaddress
import urllib.request


def is_loopback(host):
    if (host or '').lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are never followed, so credentials cannot leave the configured origin."""

    def redirect_request(self, *args, **kwargs):
        return None
