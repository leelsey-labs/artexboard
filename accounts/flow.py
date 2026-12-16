# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The steps of a sign-in. Until the last one passes, the session holds only a pending marker: the user is not
signed in, so nothing that checks request.user can be reached half-way."""

import time

from django.conf import settings
from django.contrib.auth import get_user_model, login, logout
from django.db import transaction
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.utils.http import url_has_allowed_host_and_scheme

from audit.log import OutcomeNotLogged

from . import audit
from .models import ExternalIdentity, RecoveryCode, TOTPDevice
from .throttle import client_ip
from .totp import match, recovery_digest

PENDING = 'ab_pending'
METHOD = 'ab_auth'  # how this session signed in, e.g. password+totp
STAMP = 'ab_2fa'  # the two-step setup this session signed in under
PENDING_SECONDS = 300


def has_second_factor(method):
    return '+' in (method or '')


def safe_next(request, raw):
    if raw and url_has_allowed_host_and_scheme(raw, allowed_hosts={request.get_host()},
                                                require_https=request.is_secure()):
        return raw
    return reverse('home')


def device(user):
    return TOTPDevice.objects.filter(user=user).first()


def two_step_stamp(user):
    """Changes whenever the user's authenticator or recovery codes are set up, replaced, reset or removed."""
    dev = TOTPDevice.objects.filter(user=user).values_list('pk', 'confirmed_at').first()
    newest = RecoveryCode.objects.filter(user=user).order_by('-pk').values_list('pk', flat=True).first()
    return f'{dev[0]}:{dev[1].timestamp()}:{newest}' if dev else f'-:{newest}'


def keep_session(request, user):
    """After a user changes their own two-step setup: this session stays signed in, their others do not."""
    request.session[STAMP] = two_step_stamp(user)


def second_step(user):
    """The view that comes next for a user who passed the first factor, or '' when sign-in can complete."""
    if device(user):
        return 'accounts:verify'
    if settings.REQUIRE_2FA:
        return 'accounts:enrol'
    return ''


def hold(request, user, method, next_url, step, link=None):
    """Remember a passed first factor and the one step allowed next. The session key changes here, so a key
    planted in the browser beforehand does not carry the pending sign-in. A single sign-on identity to bind waits
    here too, until the last step passes."""
    request.session.cycle_key()
    request.session[PENDING] = {'uid': user.pk, 'method': method, 'at': time.time(), 'next': next_url,
                                'step': step, 'hash': user.get_session_auth_hash()}
    if link:
        request.session[PENDING]['link'] = link


def pending(request, step):
    """The user waiting at this step and the pending record, or (None, None). A pending sign-in lapses after
    five minutes, and when the password changes meanwhile; it is good only for the step it was sent to, and
    enrolment only while the account still has no authenticator."""
    p = request.session.get(PENDING)
    if not isinstance(p, dict) or time.time() - p.get('at', 0) > PENDING_SECONDS:
        request.session.pop(PENDING, None)
        return None, None
    user = get_user_model().objects.filter(pk=p.get('uid'), is_active=True, is_staff=True).first()
    if user is None or not constant_time_compare(user.get_session_auth_hash(), p.get('hash', '')):
        request.session.pop(PENDING, None)
        return None, None
    if p.get('step') != step or second_step(user) != step:
        return None, None
    return user, p


class LinkRefused(Exception):
    pass


def bind(user, link):
    """Bind a single sign-on identity to user, audited. Raises LinkRefused when either side was bound meanwhile."""
    issuer, subject = link['issuer'], link['subject']
    name = user.get_username()

    def create():
        # IMMEDIATE transactions take the write lock first, so two sign-ins cannot both pass the check.
        with transaction.atomic():
            if (ExternalIdentity.objects.filter(issuer=issuer, subject=subject).exists()
                    or user.identities.filter(issuer=issuer).exists()):
                raise LinkRefused('this account or identity was linked at this provider meanwhile; sign in again')
            ExternalIdentity.objects.create(user=user, issuer=issuer, subject=subject, last_used=timezone.now())

    audit.done(name, 'auth.sso.link', name, {'issuer': issuer, 'subject': subject}, create)


def complete(request, user, method, link=None):
    """Sign in and record it, first binding the single sign-on identity this sign-in started with, if any.
    Raises AuditError, leaving nobody signed in, when the sign-in or its outcome cannot be recorded, and
    LinkRefused when the identity can no longer be bound."""
    p = request.session.get(PENDING)
    if link is None and isinstance(p, dict) and p.get('uid') == user.pk:
        link = p.get('link')
    if link:
        bind(user, link)
    name = user.get_username()
    try:
        audit.done(name, 'auth.login', name, {'method': method, 'ip': client_ip(request)},
                   lambda: login(request, user, backend=settings.AUTHENTICATION_BACKENDS[0]))
    except OutcomeNotLogged:
        logout(request)
        raise
    request.session.pop(PENDING, None)
    request.session[METHOD] = method
    request.session[STAMP] = two_step_stamp(user)


def check_code(user, raw, recovery=True):
    """'totp' or 'recovery' when raw is a valid second factor for user, else None. Each code works once: the
    conditional updates make two simultaneous uses of one code succeed only once."""
    dev = device(user)
    if dev:
        step = match(dev.secret, raw, after=dev.last_step)
        if step is not None and TOTPDevice.objects.filter(pk=dev.pk, last_step__lt=step).update(last_step=step):
            return 'totp'
    digest = recovery_digest(raw) if recovery else ''
    if digest and RecoveryCode.objects.filter(user=user, digest=digest, used_at__isnull=True).update(
            used_at=timezone.now()):
        return 'recovery'
    return None


def reset_second_factor(actor, user):
    """Remove a user's authenticator and recovery codes, audited under the person doing it."""
    def remove():
        with transaction.atomic():
            TOTPDevice.objects.filter(user=user).delete()
            RecoveryCode.objects.filter(user=user).delete()

    audit.done(actor, 'auth.2fa.reset', user.get_username(), None, remove)


def unlink_sso(actor, user):
    """Remove a user's single sign-on links, so the next provider sign-in matches the account afresh."""
    links = user.identities.all()
    detail = {'identities': ', '.join(str(i) for i in links)}
    audit.done(actor, 'auth.sso.unlink', user.get_username(), detail, links.delete)
