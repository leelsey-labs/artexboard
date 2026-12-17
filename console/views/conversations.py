# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Stand-alone agent conversations: list, start, transcript by polling, send, stop and the target gate."""

from django import forms
from django.contrib import messages
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.views.decorators.http import require_POST

from core.access import member, need
from core.pages import form_page
from core.text import line

from ..forms import Plain, text_field
from ..pages import VIEW, act, confirm_page, guarded_page, live, may, perm, render, tidy, weaken_page
from ..services import conversations as svc
from .sessions import ChatForm, entry

CHAT = perm('use_chat')


def _back():
    return reverse('console:conversations')


@member
def conversation_list(request):
    need(request, VIEW)
    rows, error = live(svc.conversations)
    return render(request, 'console/conversations/list.html', {
        'title': 'Conversations', 'rows': tidy(rows or [], 300), 'error': error,
        'can_chat': may(request, 'use_chat')}, 'conversations')


class NewForm(Plain):
    agent_key = text_field('Agent key', 128, help_text='Such as main or worker.')
    title = text_field('Title', 200, required=False)
    target_gate = forms.BooleanField(required=False, initial=True, label='Keep the target gate on',
                                     help_text='Without it the agent may reach any host.')


@member
def start(request):
    need(request, CHAT)
    return guarded_page(request, 'Start a conversation', _back(), NewForm,
                        lambda who, d, reason: svc.create(who, d['agent_key'], d['title'], d['target_gate'], reason),
                        lambda d: not d['target_gate'], initial={'target_gate': True}, done='Started.')


@member
def detail(request, conv_id):
    need(request, VIEW)
    rows, error = live(svc.conversations)
    conv = next((c for c in rows or [] if str(c.get('id')) == str(conv_id)), {})
    return render(request, 'console/conversations/detail.html', {
        'title': line(str(conv.get('title') or f'Conversation {conv_id}'), 200), 'conv': tidy(conv, 300),
        'conv_id': conv_id, 'error': error, 'feed': reverse('console:conversation_feed', args=[conv_id]),
        'chat_form': ChatForm() if may(request, 'use_chat') else None}, 'conversations')


@member
def feed(request, conv_id):
    need(request, VIEW)
    try:
        since = max(0, int(request.GET.get('since') or 0))
    except ValueError:
        since = 0
    r, error = live(lambda: svc.messages(conv_id, since))
    if error:
        return JsonResponse({'error': error}, status=502)
    items, cursor = r
    return JsonResponse({'items': [entry(a) for a in items], 'cursor': cursor}, headers={'Cache-Control': 'no-store'})


def _here(conv_id):
    return reverse('console:conversation', args=[conv_id])


@member
@require_POST
def send(request, conv_id):
    need(request, CHAT)
    form = ChatForm(request.POST)
    if not form.is_valid():
        messages.error(request, 'Write a message.')
        return redirect(_here(conv_id))
    return act(request, lambda who: svc.send(who, conv_id, form.cleaned_data['message']), 'Sent.', _here(conv_id))


@member
@require_POST
def stop(request, conv_id):
    need(request, CHAT)
    return act(request, lambda who: svc.stop(who, conv_id), 'Stopped.', _here(conv_id))


@member
def gate(request, conv_id, state):
    need(request, CHAT)
    if state == 'on':
        return confirm_page(request, 'Turn the target gate on', _here(conv_id),
                            lambda who: svc.set_gate(who, conv_id, True), 'The gate is on.')
    return weaken_page(request, 'Turn the target gate off', _here(conv_id),
                       lambda who, reason: svc.set_gate(who, conv_id, False, reason), 'The gate is off.',
                       intro='Without the gate this conversation may reach any host.')


class RenameForm(Plain):
    title = text_field('Title', 200)


@member
def rename(request, conv_id):
    need(request, CHAT)
    form = RenameForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        return act(request, lambda who: svc.rename(who, conv_id, form.cleaned_data['title']), 'Renamed.',
                   _here(conv_id))
    return form_page(request, form, 'Rename', subject=f'Conversation {conv_id}', back=_here(conv_id), submit='Save')


@member
def delete(request, conv_id):
    need(request, CHAT)
    return confirm_page(request, f'Delete conversation {conv_id}', _back(), lambda who: svc.delete(who, conv_id),
                        'Deleted.', danger=True, submit='Delete')
