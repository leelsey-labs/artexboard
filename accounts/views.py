# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Sign-in: password or single sign-on, then an authenticator code, with enrolment when one is required."""

from django.conf import settings
from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth import views as auth_views
from django.db import transaction
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.utils import timezone
from django.utils.safestring import mark_safe
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.debug import sensitive_post_parameters

from audit.log import AuditError, OutcomeNotLogged

from . import audit, flow, oidc, qr, throttle, totp
from .forms import CodeForm, EnrolConfirmForm, EnrolForm, LoginForm
from .models import ExternalIdentity, RecoveryCode, TOTPDevice

Kind = throttle.Kind
ENROL = 'ab_enrol'
BAD_LOGIN = 'Enter the correct username and password for a staff account. Both are case-sensitive.'


def page(request, template, context, status=200):
    return TemplateResponse(request, template, context, status=status)


def login_page(request, form=None, next_url='', error='', status=200):
    if form is None and settings.PASSWORD_LOGIN:
        form = LoginForm()
    return page(request, 'accounts/login.html', {
        'title': 'Sign in', 'form': form, 'next': next_url, 'error': error, 'sso_name': settings.OIDC_NAME,
        'sso': oidc.enabled(), 'reset': bool(settings.EMAIL_HOST),
    }, status=status)


def proceed(request, user, method, next_url, link=None):
    """After the first factor: on to the second step, or signed in when none is needed."""
    step = flow.second_step(user)
    if step:
        flow.hold(request, user, method, next_url, step, link)
        return redirect(step)
    flow.complete(request, user, method, link)
    return HttpResponseRedirect(next_url)


@sensitive_post_parameters('password')
@csrf_protect
@never_cache
def login_view(request, extra_context=None):
    next_url = flow.safe_next(request, request.POST.get('next') or request.GET.get('next'))
    user = request.user
    if request.method == 'GET' and user.is_authenticated and user.is_active and user.is_staff:
        return HttpResponseRedirect(next_url)
    if request.method != 'POST':
        return login_page(request, next_url=next_url)
    if not settings.PASSWORD_LOGIN:
        return login_page(request, next_url=next_url, error='Password sign-in is turned off.', status=403)
    form = LoginForm(request.POST)
    if not form.is_valid():
        return login_page(request, form, next_url)
    username, ip = form.cleaned_data['username'], throttle.client_ip(request)
    wait = throttle.claim(Kind.PASSWORD, username, ip)
    if wait:
        audit.refused(audit.ANONYMOUS, 'auth.login', username, {'method': 'password', 'ip': ip, 'reason': 'locked out'})
        return login_page(request, form, next_url, throttle.locked_message(wait), status=429)
    user = authenticate(request, username=username, password=form.cleaned_data['password'])
    if user is None or not user.is_staff:
        locked = throttle.retry_after(Kind.PASSWORD, username, ip)
        audit.refused(audit.ANONYMOUS, 'auth.login', username,
                      {'method': 'password', 'ip': ip, 'reason': 'locked out' if locked else 'wrong credentials'})
        return login_page(request, form, next_url, throttle.locked_message(locked) if locked else BAD_LOGIN,
                          status=429 if locked else 200)
    throttle.clear(Kind.PASSWORD, username, ip)
    try:
        return proceed(request, user, 'password', next_url)
    except AuditError as exc:
        return login_page(request, form, next_url, audit.unavailable(exc), status=503)


logout_view = auth_views.LogoutView.as_view(template_name='accounts/logged_out.html',
                                          extra_context={'title': 'Signed out'})


@sensitive_post_parameters('code')
@csrf_protect
@never_cache
def verify_view(request):
    user, pending = flow.pending(request, 'accounts:verify')
    if user is None:
        return redirect('accounts:login')
    form = CodeForm(request.POST or None)
    error = ''
    if request.method == 'POST' and form.is_valid():
        name, ip = user.get_username(), throttle.client_ip(request)
        wait = throttle.claim(Kind.CODE, name, ip)
        how = None if wait else flow.check_code(user, form.cleaned_data['code'])
        if wait:
            audit.refused(name, 'auth.code', name, {'ip': ip, 'reason': 'locked out'})
            error = throttle.locked_message(wait)
        elif how:
            throttle.clear(Kind.CODE, name, ip)
            try:
                flow.complete(request, user, f'{pending["method"]}+{how}')
                return HttpResponseRedirect(pending['next'])
            except AuditError as exc:
                error = audit.unavailable(exc)
            except flow.LinkRefused as exc:
                error = f'Single sign-on failed: {exc}.'
        else:
            audit.refused(name, 'auth.code', name, {'ip': ip, 'reason': 'wrong code'})
            error = 'That code is not valid. Codes change every 30 seconds; use the one the app shows now.'
        form = CodeForm()  # a refused code is not shown again
    return page(request, 'accounts/verify.html', {'title': 'Two-step verification', 'form': form, 'error': error,
                                                  'username': user.get_username()})


def _enrol_secret(request, user):
    held = request.session.get(ENROL)
    if not isinstance(held, dict) or held.get('uid') != user.pk:
        held = {'uid': user.pk, 'secret': totp.new_secret()}
        request.session[ENROL] = held
    return held['secret']


def save_device(user, secret, step, actor, action, ip):
    """Store a confirmed authenticator and fresh recovery codes, replacing any old ones. Returns the codes and a
    warning: once stored, the codes are returned even if the audit outcome is not, as they cannot be shown again."""
    codes = totp.new_recovery_codes()

    def store():
        with transaction.atomic():
            TOTPDevice.objects.update_or_create(user=user, defaults={'secret': secret, 'last_step': step,
                                                                     'confirmed_at': timezone.now()})
            RecoveryCode.objects.filter(user=user).delete()
            RecoveryCode.objects.bulk_create(RecoveryCode(user=user, digest=totp.recovery_digest(c)) for c in codes)

    name = user.get_username()
    try:
        audit.done(actor, action, name, {'ip': ip, 'recovery_codes': len(codes)}, store)
    except OutcomeNotLogged as exc:
        return codes, audit.unrecorded(exc)
    return codes, ''
    return codes


@sensitive_post_parameters('code', 'current_password', 'current_code')
@csrf_protect
@never_cache
def enrol_view(request):
    """Set up an authenticator: forced during sign-in when two-step verification is required, or by choice (or
    to replace a lost phone) once signed in."""
    signed_in = request.user.is_authenticated
    if signed_in:
        if not request.user.is_staff:
            raise Http404
        user, pending = request.user, None
    else:
        user, pending = flow.pending(request, 'accounts:enrol')
        if user is None:
            return redirect('accounts:login')
    secret = _enrol_secret(request, user)

    def make(data=None):
        return EnrolConfirmForm(user, data) if signed_in else EnrolForm(data)

    form, error = make(request.POST if request.method == 'POST' else None), ''
    if request.method == 'POST':
        name, ip = user.get_username(), throttle.client_ip(request)
        wait = throttle.retry_after(Kind.CODE, name, ip)
        if signed_in:
            wait = max(wait, throttle.retry_after(Kind.PASSWORD, name, ip))
        step = None if wait else totp.match(secret, request.POST.get('code'))
        if wait:
            error, form = throttle.locked_message(wait), make()  # an unbound form: nothing is checked
        elif not form.is_valid():
            if form.non_field_errors():
                throttle.record(Kind.PASSWORD, name, ip)
                audit.refused(name, 'auth.confirm', name, {'ip': ip, 'reason': 'wrong password or code'})
        elif step is None:
            throttle.record(Kind.CODE, name, ip)
            audit.refused(name, 'auth.2fa.enrol', name, {'ip': ip, 'reason': 'wrong code'})
            error = 'That code is not valid. Check the app shows artexboard and enter the current code.'
        else:
            throttle.clear(Kind.CODE, name, ip)
            replacing = flow.device(user) is not None
            try:
                codes, warning = save_device(user, secret, step, name,
                                             'auth.2fa.replace' if replacing else 'auth.2fa.enrol', ip)
            except AuditError as exc:
                error = audit.unavailable(exc)
            else:
                request.session.pop(ENROL, None)
                next_url = reverse('accounts:account')
                if signed_in:
                    flow.keep_session(request, user)
                elif pending:
                    # The codes are stored: they are shown even if the sign-in now fails, as they cannot be again.
                    try:
                        flow.complete(request, user, f'{pending["method"]}+totp')
                        next_url = pending['next']
                    except (AuditError, flow.LinkRefused) as exc:
                        why = (f'Single sign-on failed: {exc}.' if isinstance(exc, flow.LinkRefused)
                               else audit.unavailable(exc))
                        warning = f'{why} Your authenticator is set up: sign in again with it.'
                        next_url = reverse('accounts:login')
                return page(request, 'accounts/codes.html', {'title': 'Save your recovery codes', 'codes': codes,
                                                             'next': next_url, 'signed_in': signed_in,
                                                             'error': warning})
    return page(request, 'accounts/enrol.html', {
        'title': 'Replace your authenticator' if signed_in and flow.device(user) else 'Set up two-step verification',
        'form': form, 'error': error, 'username': user.get_username(), 'signed_in': signed_in,
        'required': settings.REQUIRE_2FA, 'qr': mark_safe(qr.svg(totp.uri(secret, user.get_username()))),
        'secret': totp.grouped(secret),
    })


@never_cache
def sso_start(request):
    if not oidc.enabled():
        raise Http404
    next_url = flow.safe_next(request, request.GET.get('next'))
    try:
        url = oidc.begin(request, request.build_absolute_uri(reverse('accounts:sso_callback')), next_url)
    except oidc.OIDCError as exc:
        return login_page(request, next_url=next_url, error=f'Single sign-on is unavailable: {exc}.', status=502)
    return HttpResponseRedirect(url)


def sso_user(claims):
    """The local account for these claims: the one already bound to the subject, else an active staff account
    matching the configured claim, which is then bound. Accounts are never created here."""
    issuer, subject = settings.OIDC_ISSUER, claims['sub']
    identity = ExternalIdentity.objects.select_related('user').filter(issuer=issuer, subject=subject).first()
    if identity:
        user = identity.user
    else:
        claim = settings.OIDC_USERNAME_CLAIM
        value = claims.get(claim)
        if not isinstance(value, str) or not value:
            raise oidc.OIDCError(f'the identity provider sent no {claim} claim')
        users = get_user_model().objects
        if claim == 'email':
            if claims.get('email_verified') is not True:
                raise oidc.OIDCError('the identity provider has not verified this email address')
            matches = list(users.filter(email__iexact=value)[:2])
        else:
            matches = list(users.filter(username=value)[:2])
        if len(matches) != 1:
            raise oidc.OIDCError('no single artexboard account matches this identity; ask an administrator')
        user = matches[0]
        if user.identities.filter(issuer=issuer).exists():
            raise oidc.OIDCError('this artexboard account is linked to another identity at this provider; ask '
                                 'an administrator')
    if not (user.is_active and user.is_staff):
        raise oidc.OIDCError('this account cannot use artexboard')
    return user, identity


@never_cache
def sso_callback(request):
    if not oidc.enabled():
        raise Http404
    ip = throttle.client_ip(request)
    try:
        claims, next_url = oidc.finish(request, request.build_absolute_uri(reverse('accounts:sso_callback')))
        user, identity = sso_user(claims)
    except oidc.OIDCError as exc:
        audit.refused(audit.ANONYMOUS, 'auth.login', '', {'method': 'sso', 'ip': ip, 'reason': str(exc)})
        return login_page(request, error=f'Single sign-on failed: {exc}.', status=403)
    next_url = flow.safe_next(request, next_url)
    # A new identity is bound only once the last step passes, so failing the code binds nothing.
    link = {'issuer': settings.OIDC_ISSUER, 'subject': claims['sub']} if identity is None else None
    try:
        if identity is not None:
            ExternalIdentity.objects.filter(pk=identity.pk).update(last_used=timezone.now())
        if oidc.has_mfa(claims):
            flow.complete(request, user, 'sso+mfa', link)
            return HttpResponseRedirect(next_url)
        return proceed(request, user, 'sso', next_url, link)
    except AuditError as exc:
        return login_page(request, next_url=next_url, error=audit.unavailable(exc), status=503)
    except flow.LinkRefused as exc:
        return login_page(request, next_url=next_url, error=f'Single sign-on failed: {exc}.', status=403)
