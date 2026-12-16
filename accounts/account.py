# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Account security for the signed-in user, and password changes and resets, every one audited."""

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import views as auth_views
from django.db import transaction
from django.http import Http404
from django.shortcuts import redirect
from django.urls import reverse, reverse_lazy
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods

from audit.log import AuditError, OutcomeNotLogged, read_tail
from core.access import member
from core.text import line

from . import audit, flow, throttle, totp
from .forms import ConfirmForm
from .models import RecoveryCode, TOTPDevice
from .views import page

Kind = throttle.Kind
HISTORY = 12
ACTIONS = {
    'auth.login': 'Signed in', 'auth.logout': 'Signed out', 'auth.2fa.enrol': 'Two-step verification turned on',
    'auth.2fa.replace': 'Authenticator replaced', 'auth.2fa.disable': 'Two-step verification turned off',
    'auth.2fa.codes': 'New recovery codes', 'auth.2fa.reset': 'Two-step verification reset by an administrator',
    'auth.sso.link': 'Single sign-on linked', 'auth.password.change': 'Password changed',
    'auth.password.reset': 'Password reset by email', 'auth.sso.unlink': 'Single sign-on unlinked by an administrator',
}
REFUSED = {
    'auth.login': 'Sign-in refused', 'auth.code': 'Code refused', 'auth.2fa.enrol': 'Set-up code refused',
    'auth.confirm': 'Confirmation refused',
}


def history(username):
    """The newest sign-in events by or against this account; an attacker's guesses at it show here too."""
    try:
        entries = read_tail(2000)
    except (AuditError, OSError):
        return None
    rows, outcomes = [], {}
    for e in entries:
        action, phase = e.get('action', ''), e.get('phase')
        if username not in (e.get('actor'), e.get('target')):
            continue
        key = (e.get('actor'), action, e.get('target'))
        if phase == 'attempt':
            row = outcomes.pop(key, None)  # newest first, so an outcome is read before its attempt
            if row is not None:
                row.update(_detail(e))
            continue
        what = REFUSED.get(action) if phase == 'denied' else ACTIONS.get(action) if phase == 'ok' else None
        row = {'time': e.get('time'), 'what': what, 'refused': phase == 'denied', **_detail(e)}
        if what and len(rows) < HISTORY:
            rows.append(row)
        if phase != 'denied':  # refusals are single entries; ok and error outcomes follow an attempt
            outcomes[key] = row
    return rows


def _detail(entry):
    detail = entry.get('detail') or {}
    return {'how': line(detail.get('method') or detail.get('reason') or '', 60), 'ip': line(detail.get('ip') or '', 45)}


@member
def account_view(request):
    user = request.user
    dev = flow.device(user)
    codes = RecoveryCode.objects.filter(user=user, used_at__isnull=True).count() if dev else 0
    return page(request, 'accounts/account.html', {
        'title': 'Account security', 'device': dev, 'codes_left': codes, 'required': settings.REQUIRE_2FA,
        'identities': list(user.identities.order_by('-linked_at')), 'history': history(user.get_username()),
        'method': request.session.get(flow.METHOD, ''), 'sso': settings.OIDC_ISSUER, 'sso_name': settings.OIDC_NAME,
        'low': dev is not None and codes <= 3,
    })


def confirmed(request, form):
    """Validate a ConfirmForm under the same lockout as sign-in, so a stolen session cannot guess the password.
    Returns (ok, form, error); while locked out the form is swapped for an empty one, so nothing is checked."""
    name, ip = request.user.get_username(), throttle.client_ip(request)
    wait = throttle.claim(Kind.PASSWORD, name, ip)
    if wait:
        audit.refused(name, 'auth.confirm', name, {'ip': ip, 'reason': 'locked out'})
        return False, ConfirmForm(request.user), throttle.locked_message(wait)
    if form.is_valid():
        throttle.unclaim(Kind.PASSWORD, name, ip)
        return True, form, ''
    if form.non_field_errors():
        audit.refused(name, 'auth.confirm', name, {'ip': ip, 'reason': 'wrong password or code'})
    else:
        throttle.unclaim(Kind.PASSWORD, name, ip)
    return False, form, ''


@sensitive_post_parameters('current_password', 'current_code')
@member
@require_http_methods(['GET', 'POST'])
def recovery_view(request):
    user = request.user
    if flow.device(user) is None:
        return redirect('accounts:account')
    form, ok, error = ConfirmForm(user, request.POST or None), False, ''
    if request.method == 'POST':
        ok, form, error = confirmed(request, form)
    if ok:
        codes = totp.new_recovery_codes()
        name = user.get_username()

        def store():
            with transaction.atomic():
                RecoveryCode.objects.filter(user=user).delete()
                RecoveryCode.objects.bulk_create(RecoveryCode(user=user, digest=totp.recovery_digest(c))
                                                 for c in codes)
        warning = None
        try:
            audit.done(name, 'auth.2fa.codes', name, {'ip': throttle.client_ip(request)}, store)
            warning = ''
        except OutcomeNotLogged as exc:  # stored: shown anyway, as they cannot be shown again
            warning = audit.unrecorded(exc)
        except AuditError as exc:
            form.add_error(None, audit.unavailable(exc))
        if warning is not None:
            flow.keep_session(request, user)
            return page(request, 'accounts/codes.html', {'title': 'Save your recovery codes', 'codes': codes,
                                                         'next': reverse('accounts:account'), 'signed_in': True,
                                                         'error': warning})
    return page(request, 'accounts/confirm.html', {
        'title': 'New recovery codes', 'form': form, 'error': error, 'submit': 'Make new codes', 'danger': False,
        'intro': 'Your current recovery codes stop working, used or not, and ten new ones are shown once.'})


@sensitive_post_parameters('current_password', 'current_code')
@member
@require_http_methods(['GET', 'POST'])
def disable_view(request):
    user = request.user
    if settings.REQUIRE_2FA or flow.device(user) is None:
        return redirect('accounts:account')
    form, ok, error = ConfirmForm(user, request.POST or None), False, ''
    if request.method == 'POST':
        ok, form, error = confirmed(request, form)
    if ok:
        name = user.get_username()

        def remove():
            with transaction.atomic():
                TOTPDevice.objects.filter(user=user).delete()
                RecoveryCode.objects.filter(user=user).delete()
        try:
            audit.done(name, 'auth.2fa.disable', name, {'ip': throttle.client_ip(request)}, remove)
            flow.keep_session(request, user)
            messages.warning(request, 'Two-step verification is off. Your password alone now signs you in.')
            return redirect('accounts:account')
        except AuditError as exc:
            form.add_error(None, audit.unavailable(exc))
    return page(request, 'accounts/confirm.html', {
        'title': 'Turn off two-step verification', 'form': form, 'error': error, 'submit': 'Turn off',
        'danger': True,
        'intro': 'Your authenticator and recovery codes stop working, and a password alone signs you in.'})


class PasswordChange(auth_views.PasswordChangeView):
    """A password change, recorded in the audit log and under the sign-in lockout: a wrong old password counts
    as a failed sign-in, and while locked out the old password is not checked at all."""

    template_name = 'accounts/password.html'
    success_url = reverse_lazy('accounts:account')
    extra_context = {'title': 'Change your password'}

    def post(self, request, *args, **kwargs):
        self.ip, name = throttle.client_ip(request), request.user.get_username()
        wait = throttle.claim(Kind.PASSWORD, name, self.ip)
        if wait:
            audit.refused(name, 'auth.confirm', name, {'ip': self.ip, 'reason': 'locked out'})
            messages.error(request, throttle.locked_message(wait))
            return self.render_to_response(self.get_context_data(form=self.get_form_class()(user=request.user)))
        return super().post(request, *args, **kwargs)

    def form_invalid(self, form):
        name = self.request.user.get_username()
        if form.has_error('old_password', 'password_incorrect'):
            audit.refused(name, 'auth.confirm', name, {'ip': self.ip, 'reason': 'wrong password'})
        else:
            throttle.unclaim(Kind.PASSWORD, name, self.ip)
        return super().form_invalid(form)

    def form_valid(self, form):
        name = self.request.user.get_username()
        throttle.unclaim(Kind.PASSWORD, name, self.ip)
        try:
            response = audit.done(name, 'auth.password.change', name, {'ip': self.ip},
                                  lambda: super(PasswordChange, self).form_valid(form))
        except AuditError as exc:
            form.add_error(None, audit.unavailable(exc))
            return super().form_invalid(form)
        messages.success(self.request, 'Your password has been changed.')
        return response


password_view = member(PasswordChange.as_view())


class EmailConfigured:
    def dispatch(self, request, *args, **kwargs):
        if not settings.EMAIL_HOST:
            raise Http404
        return super().dispatch(request, *args, **kwargs)


class ResetRequest(EmailConfigured, auth_views.PasswordResetView):
    """The reply is the same whether or not the address has an account. Requests are limited per address and
    per email, like failed sign-ins."""

    template_name = 'accounts/reset_request.html'
    email_template_name = 'accounts/reset_email.txt'
    subject_template_name = 'accounts/reset_subject.txt'
    success_url = reverse_lazy('accounts:reset_sent')
    extra_context = {'title': 'Reset your password'}

    def form_valid(self, form):
        email, ip = form.cleaned_data['email'], throttle.client_ip(self.request)
        wait = throttle.claim(Kind.RESET, email, ip)
        if wait:
            form.add_error(None, throttle.locked_message(wait, 'reset requests'))
            return self.form_invalid(form)
        audit.note(audit.ANONYMOUS, 'auth.password.reset_request', email, {'ip': ip})
        return super().form_valid(form)


class ResetSent(EmailConfigured, auth_views.PasswordResetDoneView):
    template_name = 'accounts/reset_sent.html'
    extra_context = {'title': 'Check your email'}


class ResetConfirm(EmailConfigured, auth_views.PasswordResetConfirmView):
    template_name = 'accounts/reset_confirm.html'
    success_url = reverse_lazy('accounts:reset_done')
    extra_context = {'title': 'Choose a new password'}

    def form_valid(self, form):
        name = self.user.get_username()
        try:
            return audit.done(name, 'auth.password.reset', name, {'ip': throttle.client_ip(self.request)},
                              lambda: super(ResetConfirm, self).form_valid(form))
        except AuditError as exc:
            form.add_error(None, audit.unavailable(exc))
            return self.form_invalid(form)


class ResetDone(EmailConfigured, auth_views.PasswordResetCompleteView):
    template_name = 'accounts/reset_done.html'
    extra_context = {'title': 'Password changed'}
