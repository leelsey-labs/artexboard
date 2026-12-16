# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.contrib.auth.signals import user_logged_out
from django.dispatch import receiver

from . import audit
from .throttle import client_ip


@receiver(user_logged_out)
def _logged_out(sender, request, user, **kwargs):
    if user is not None:
        name = user.get_username()
        audit.note(name, 'auth.logout', name, {'ip': client_ip(request) if request else ''})
