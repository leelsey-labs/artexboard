# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Captured traffic: the list, one exchange with its bodies (raw), replay, HAR import and export, and deletes."""

import tempfile

from django import forms
from django.http import FileResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.views.decorators.http import require_POST

from core.access import member, need
from core.pages import form_page
from core.text import clean
from runs.views.common import FAILURES, actor, fail

from ..forms import Plain, as_json, text_field
from ..pages import VIEW, act, confirm_page, live, may, perm, render, tidy, weaken_page
from ..services import data as svc
from .common import page_number

RAW = perm('view_raw')
MANAGE = perm('manage_traffic')


def _filters(request):
    return {k: (request.GET.get(k) or '').strip()[:500] for k in svc.TRAFFIC_FILTERS}


@member
def traffic_list(request):
    need(request, VIEW)
    f, page = _filters(request), page_number(request)
    r, error = live(lambda: svc.traffic(f, page))
    r = tidy(r or {}, 300)
    rows = r.get('exchanges') or r.get('items') or []
    return render(request, 'console/data/traffic.html', {
        'title': 'Traffic', 'rows': rows, 'error': error, 'f': f, 'page': page, 'more': len(rows) >= 50,
        'enabled': r.get('enabled', True), 'query': request.GET.urlencode(),
        'can_raw': may(request, 'view_raw'), 'can_manage': may(request, 'manage_traffic'),
        'can_replay': may(request, 'replay_traffic')}, 'data')


@member
def exchange(request, exchange_id):
    need(request, RAW)
    r, error = live(lambda: svc.exchange(actor(request), exchange_id))
    pretty = clean(as_json(r))[:2_000_000] if r else ''
    return render(request, 'console/data/exchange.html', {
        'title': f'Exchange {exchange_id}', 'id': exchange_id, 'error': error, 'body': pretty,
        'req': tidy((r or {}).get('req') or {}, 2000), 'can_replay': may(request, 'replay_traffic')}, 'data')


@member
def export(request):
    need(request, RAW)
    out = tempfile.TemporaryFile()
    try:
        svc.export_har(actor(request), _filters(request), out)
    except FAILURES as exc:
        out.close()
        fail(request, exc)
        return redirect(reverse('console:traffic'))
    except BaseException:
        out.close()
        raise
    out.seek(0)
    resp = FileResponse(out, as_attachment=True, filename='artex-traffic.har', content_type='application/json')
    resp['Cache-Control'] = 'no-store'
    return resp


class ImportForm(forms.Form):
    har = forms.FileField(label='HAR file', help_text='At most 32 MiB.')


@member
def import_har(request):
    need(request, MANAGE)
    form = ImportForm(request.POST or None, request.FILES or None)
    if request.method == 'POST' and form.is_valid():
        f = form.cleaned_data['har']
        if f.size > svc.MAX_UPLOAD:
            form.add_error('har', 'The file is too large.')
        else:
            return act(request, lambda who: svc.import_har(who, f.read()), 'Imported the HAR file.',
                       reverse('console:traffic'))
    return form_page(request, form, 'Import a HAR file', subject='Console', back=reverse('console:traffic'),
                     submit='Import')


class ReplayForm(Plain):
    multiline = ('headers', 'body')
    method = forms.ChoiceField(choices=[(m, m) for m in svc.REPLAY_METHODS])
    url = forms.URLField(max_length=8192, assume_scheme='https')
    headers = text_field('Headers', 65536, required=False, rows=6, help_text='One "Name: value" per line.')
    body = text_field('Body', svc.MAX_REPLAY_BODY, required=False, rows=8)
    apply_rules = forms.BooleanField(required=False, initial=True, label='Apply rewrite rules')


@member
def replay(request):
    need(request, perm('replay_traffic'))
    form = ReplayForm(request.POST or None, initial=request.GET or None)
    result = None
    if request.method == 'POST' and form.is_valid():
        d = form.cleaned_data
        try:
            result = tidy(svc.replay(actor(request), d['method'], d['url'], d['headers'], d['body'],
                                     d['apply_rules']), 4000)
        except FAILURES as exc:
            form.add_error(None, str(exc)[:500])
    return render(request, 'console/data/replay.html', {
        'title': 'Replay a request', 'form': form, 'result': result,
        'raw': clean(str((result or {}).get('raw') or ''))[:1_000_000]}, 'data')


@member
@require_POST
def delete_host(request):
    need(request, MANAGE)
    host = request.POST.get('host') or ''
    return act(request, lambda who: svc.delete_traffic(who, host), f'Deleted the traffic of {host[:100]}.',
               reverse('console:traffic'))


@member
def delete_all(request):
    need(request, MANAGE)
    return weaken_page(request, 'Delete all traffic', reverse('console:traffic'),
                       lambda who, reason: svc.delete_traffic(who, everything=True, reason=reason),
                       'Deleted all captured traffic.',
                       intro='Every captured request and response goes, including what board runs and their '
                             'findings point at. This cannot be undone; export a HAR file first if you need it.')

