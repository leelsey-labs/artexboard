# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Page helpers shared by the console's views."""

from django.contrib import messages
from django.shortcuts import redirect
from django.template.response import TemplateResponse

from accounts.account import confirmed
from core.access import need
from core.pages import form_page
from core.text import line
from runs.views.common import FAILURES, actor, fail

from .forms import ConfirmForm, JSONForm, WeakenForm, as_json

VIEW = 'console.view_console'
WEAKEN = 'console.weaken_guardrail'
WEAKEN_NOTE = ('This turns off or loosens a guardrail that keeps a person in control of what ARTEX does. Give the '
               'reason; it is recorded with your name in the audit log, and your password confirms it is you.')


def perm(name):
    return f'console.{name}'


def may(request, name):
    return request.user.has_perm(perm(name))


def tidy(value, limit=300):
    """ARTEX's reply made safe to show: every string on one line, cut to limit, without control characters."""
    if isinstance(value, str):
        return line(value, limit)
    if isinstance(value, dict):
        return {str(k): tidy(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [tidy(v, limit) for v in value]
    return value


def live(fetch):
    """(value, error): what ARTEX reports, or why it could not be read."""
    try:
        return fetch(), ''
    except FAILURES as exc:
        return None, line(str(exc), 300)


def render(request, template, context, section=''):
    return TemplateResponse(request, template, {'section': section, **context})


def act(request, fn, done, back):
    """Run a write and report it; every failure is a message, never a stack trace."""
    try:
        result = fn(actor(request))
        if done:
            messages.success(request, done(result) if callable(done) else done)
    except FAILURES as exc:
        fail(request, exc)
    return redirect(back)


def confirm_page(request, title, back, apply, done, *, subject='Console', intro='', facts=None, submit='Confirm',
                 danger=False):
    """A one-button confirmation for a change that is not a guardrail."""
    if request.method == 'POST':
        return act(request, apply, done, back)
    return form_page(request, ConfirmForm(), title, subject=subject, back=back, intro=intro, facts=facts,
                     submit=submit, danger=danger)


def weaken_page(request, title, back, apply, done, *, facts=None, intro=''):
    """A change that weakens a guardrail. apply(actor, reason) makes it."""
    need(request, WEAKEN)
    form, error = WeakenForm(request.user, request.POST or None), ''
    if request.method == 'POST':
        ok, form, error = confirmed(request, form)
        if ok:
            reason = form.cleaned_data['reason']
            return act(request, lambda who: apply(who, reason), done, back)
    if error:
        form.add_error(None, error)
    return form_page(request, form, title, subject='Console', back=back, intro=intro or WEAKEN_NOTE,
                     facts=facts, submit='Confirm and make the change', danger=True,
                     status=429 if error else 200)


def json_page(request, title, back, initial, apply, done, *, kind=dict, intro=''):
    """Raw JSON editing for an ARTEX setting with no form of its own. apply(actor, value) saves it."""
    form = JSONForm(request.POST or None, kind=kind, initial={'data': as_json(initial)})
    if request.method == 'POST' and form.is_valid():
        try:
            result = apply(actor(request), form.cleaned_data['data'])
            messages.success(request, done(result) if callable(done) else done)
            return redirect(back)
        except FAILURES as exc:
            form.add_error(None, line(str(exc), 512))
    return form_page(request, form, title, subject='Console', back=back, submit='Save', intro=intro)


def guarded_page(request, title, back, form_class, apply, loosens, *, initial=None, form_kwargs=None, intro='',
                 facts=None, done='Saved.'):
    """A change that may loosen a guardrail. loosens(cleaned) decides from what was entered; when it does, the same
    form comes back asking for a reason and the password. apply(actor, cleaned, reason) makes the change."""
    kw = form_kwargs or {}
    form = form_class(request.POST or None, initial=initial, **kw)
    if request.method != 'POST' or not form.is_valid():
        return form_page(request, form, title, subject='Console', back=back, intro=intro, facts=facts, submit='Save')
    data = form.cleaned_data
    if not loosens(data):
        return act(request, lambda who: apply(who, data, ''), done, back)
    need(request, WEAKEN)
    combined = type('Guarded', (WeakenForm, form_class), {})
    if 'reason' not in request.POST:
        values = {k: request.POST.get(k) for k in form.fields}
        return form_page(request, combined(request.user, initial=values, **kw), title, subject='Console', back=back,
                         intro=WEAKEN_NOTE, facts=facts, submit='Confirm and make the change', danger=True)
    full, error = combined(request.user, request.POST, **kw), ''
    ok, full, error = confirmed(request, full)
    if ok:
        return act(request, lambda who: apply(who, full.cleaned_data, full.cleaned_data['reason']), done, back)
    if error:
        full.add_error(None, error)
    return form_page(request, full, title, subject='Console', back=back, intro=WEAKEN_NOTE, facts=facts,
                     submit='Confirm and make the change', danger=True, status=429 if error else 200)
