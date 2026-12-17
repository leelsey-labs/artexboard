# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""ARTEX's work directory: task outputs, loot and uploads. Reading a file is raw and recorded; changing one needs
write_workspace."""

import posixpath
import tempfile

from django import forms
from django.http import FileResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.http import urlencode
from django.views.decorators.http import require_POST

from core.access import member, need
from core.pages import form_page
from core.text import clean, line
from runs.views.common import FAILURES, actor, fail

from ..forms import Plain, text_field
from ..pages import VIEW, act, confirm_page, live, may, perm, render, tidy
from ..services import data as svc

RAW = perm('view_raw')
WRITE = perm('write_workspace')


def _url(name, path):
    return reverse(f'console:{name}') + '?' + urlencode({'path': path})


def _parent(path):
    return posixpath.dirname(path.rstrip('/'))


@member
def browse(request):
    need(request, VIEW)
    path = request.GET.get('path') or ''
    r, error = live(lambda: svc.ws_list(path))
    r = tidy(r or {}, 300)
    crumbs, acc = [], ''
    for part in [p for p in (r.get('path') or path).split('/') if p]:
        acc = f'{acc}/{part}' if acc else part
        crumbs.append((part, acc))
    return render(request, 'console/data/workspace.html', {
        'title': 'Workspace', 'path': r.get('path') or path, 'entries': r.get('entries') or [], 'error': error,
        'crumbs': crumbs, 'can_raw': may(request, 'view_raw'), 'can_write': may(request, 'write_workspace')},
        'data')


@member
def view_file(request):
    need(request, RAW)
    path = request.GET.get('path') or ''
    r, error = live(lambda: svc.ws_read(actor(request), path))
    r = r or {}
    return render(request, 'console/data/file.html', {
        'title': line(path, 200), 'path': path, 'parent': _parent(path), 'error': error,
        'binary': r.get('binary'), 'too_large': r.get('too_large'), 'size': r.get('size'),
        'content': clean(str(r.get('content') or ''))[:svc.MAX_FILE],
        'can_write': may(request, 'write_workspace')}, 'data')


@member
def download(request):
    need(request, RAW)
    path = request.GET.get('path') or ''
    out = tempfile.TemporaryFile()
    try:
        svc.ws_download(actor(request), path, out)
    except FAILURES as exc:
        out.close()
        fail(request, exc)
        return redirect(_url('workspace', _parent(path)))
    except BaseException:
        out.close()
        raise
    out.seek(0)
    name = posixpath.basename(path) or 'download'
    resp = FileResponse(out, as_attachment=True, filename=name, content_type='application/octet-stream')
    resp['Cache-Control'] = 'no-store'
    return resp


class FileForm(Plain):
    multiline = ('content',)
    path = text_field('Path', 1024)
    content = forms.CharField(required=False, strip=False, max_length=svc.MAX_FILE,
                              widget=forms.Textarea(attrs={'rows': 20, 'class': 'mono'}))


@member
def edit(request):
    need(request, WRITE)
    path = request.GET.get('path') or request.POST.get('path') or ''
    initial = {'path': path}
    # Showing what a file holds is a raw read: without view_raw the form starts empty and saving replaces it.
    if request.method == 'GET' and path and may(request, 'view_raw'):
        r, error = live(lambda: svc.ws_read(actor(request), path))
        if r and not r.get('binary'):
            initial['content'] = r.get('content') or ''
    form = FileForm(request.POST or None, initial=initial)
    if request.method == 'POST' and form.is_valid():
        d = form.cleaned_data
        return act(request, lambda who: svc.ws_write(who, d['path'], d['content']), 'Saved the file.',
                   _url('workspace', _parent(d['path'])))
    return form_page(request, form, 'Edit a file', subject='Workspace', back=_url('workspace', _parent(path)),
                     submit='Save file', intro='' if may(request, 'view_raw') else
                     'Reading files needs view_raw, so the current content is not shown; saving replaces it.')


@member
@require_POST
def mkdir(request):
    need(request, WRITE)
    path = request.POST.get('path') or ''
    return act(request, lambda who: svc.ws_mkdir(who, path), 'Made the folder.', _url('workspace', path))


@member
def delete(request):
    need(request, WRITE)
    path = request.GET.get('path') or request.POST.get('path') or ''
    back = _url('workspace', _parent(path))
    return confirm_page(request, f'Delete {line(path, 200)}', back, lambda who: svc.ws_delete(who, path),
                        'Deleted.', danger=True, submit='Delete', intro='Folders go with everything in them.')


class UploadForm(forms.Form):
    file = forms.FileField()


@member
def upload(request):
    need(request, WRITE)
    path = request.GET.get('path') or ''
    form = UploadForm(request.POST or None, request.FILES or None)
    if request.method == 'POST' and form.is_valid():
        f = form.cleaned_data['file']
        if f.size > svc.MAX_UPLOAD:
            form.add_error('file', 'The file is too large.')
        else:
            return act(request, lambda who: svc.ws_upload(who, path, f.name, f.read()), 'Uploaded.',
                       _url('workspace', path))
    return form_page(request, form, 'Upload a file', subject=f'Workspace /{line(path, 200)}',
                     back=_url('workspace', path), submit='Upload')
