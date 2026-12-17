# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""A task's sessions: the transcript, read by polling with a cursor, and the main-agent chat."""

from django import forms
from django.contrib import messages
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.views.decorators.http import require_POST

from artex.client import valid_id
from core.access import member, need
from core.text import clean, line

from ..forms import Plain, text_field
from ..pages import VIEW, act, live, may, perm, render
from ..services import tasks as svc

MAX_DETAIL = 20000
KEEP = ('seq', 'intent_id', 'worker', 'ts', 'kind', 'tool', 'is_error')


def entry(a):
    """One transcript entry as the page shows it; ARTEX text stays inert."""
    out = {k: line(str(a.get(k)), 120) if isinstance(a.get(k), str) else a.get(k) for k in KEEP}
    out['summary'] = clean(str(a.get('summary') or ''))[:MAX_DETAIL]
    detail = a.get('detail')
    out['detail'] = clean(detail if isinstance(detail, str) else '')[:MAX_DETAIL]
    return out


class ChatForm(Plain):
    multiline = ('message',)
    message = text_field('Message', 20000, rows=4, help_text='Sent to the task’s main agent.')



def _intent(request):
    """The ?intent= filter: an intent id, or nothing."""
    value = request.GET.get('intent') or ''
    return value if valid_id(value) else ''


@member
def sessions(request, task_id):
    need(request, VIEW)
    task, error = live(lambda: svc.task(task_id))
    return render(request, 'console/tasks/sessions.html', {
        'title': f'Sessions of task {task_id}', 'task_id': task_id, 'error': error,
        'name': line(str((task or {}).get('name') or ''), 200), 'intent': _intent(request),
        'feed': reverse('console:task_activity', args=[task_id]),
        'chat_form': ChatForm() if may(request, 'use_chat') else None}, 'tasks')


@member
def feed(request, task_id):
    """New transcript entries after ?since, for the page's poller."""
    need(request, VIEW)
    try:
        since = max(0, int(request.GET.get('since') or 0))
    except ValueError:
        since = 0
    intent = _intent(request) or None
    r, error = live(lambda: svc.activity(task_id, since, intent))
    if error:
        return JsonResponse({'error': error}, status=502)
    items = [entry(a) for a in r.get('items') or [] if isinstance(a, dict)]
    cursor = r.get('cursor') if isinstance(r.get('cursor'), int) else since
    return JsonResponse({'items': items, 'cursor': max(cursor, since)}, headers={'Cache-Control': 'no-store'})


@member
@require_POST
def chat(request, task_id):
    need(request, perm('use_chat'))
    form = ChatForm(request.POST)
    back = reverse('console:task_sessions', args=[task_id])
    if not form.is_valid():
        messages.error(request, 'Write a message.')
        return redirect(back)
    return act(request, lambda who: svc.chat(who, task_id, form.cleaned_data['message']),
               lambda r: ('The main agent replied: ' + line(str(r['reply']), 400)) if isinstance(r, dict) and r.get('reply')
               else 'Sent to the main agent; its reply appears in the transcript.', back)


@member
@require_POST
def chat_stop(request, task_id):
    need(request, perm('use_chat'))
    return act(request, lambda who: svc.stop_chat(who, task_id), 'Asked the main agent to stop.',
               reverse('console:task_sessions', args=[task_id]))


class MessageForm(Plain):
    multiline = ('message',)
    message = text_field('Message', 4000, rows=3)
    request_id = forms.RegexField(regex=r'^[A-Za-z0-9._:-]{1,128}$', widget=forms.HiddenInput)


@member
@require_POST
def message(request, task_id, intent_id):
    need(request, perm('use_chat'))
    form = MessageForm(request.POST)
    back = reverse('console:task_sessions', args=[task_id]) + f'?intent={intent_id}'
    if not form.is_valid():
        messages.error(request, 'Write a message.')
        return redirect(back)
    c = form.cleaned_data
    return act(request, lambda who: svc.message_intent(who, task_id, intent_id, c['message'], c['request_id']),
               'Sent the message to the worker.', back)
