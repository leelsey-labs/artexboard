# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Report templates kept in DATA_DIR/report_templates/<id>/: list, read, check, preview, save and delete. Saving and
deleting are recorded in the audit log first."""

import hashlib
import json
import secrets
import shutil
import tempfile
from pathlib import Path

from audit.log import Log
from runs.models import Run

from .classify import MAX_FILE_BYTES as MAX_CLASSIFICATION_BYTES
from .classify import path as classification_path
from .render import (DEFAULT_DIR, DEFAULT_ID, MAX_TEMPLATE_BYTES, TEMPLATE_ID, ReportTemplate, _read, load_template,
                     render, template_root, templates_locked, write_atomic)
from .snapshot import ReportError, build

FILES = ('template.json', 'report.md', 'report.html')
HISTORY = '.versions.json'  # the last version and content of every template id ever saved, kept across deletes


def _history(root):
    try:
        data = json.loads((root / HISTORY).read_text())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise ReportError(f'report templates: {HISTORY} cannot be read: {exc}') from exc
    if not isinstance(data, dict):
        raise ReportError(f'report templates: {HISTORY} is not a JSON object')
    return data


def _dir(tid):
    if not isinstance(tid, str) or not TEMPLATE_ID.match(tid):
        raise ReportError('a template id is lower-case letters, digits and hyphens, starting with a letter or digit')
    if tid == DEFAULT_ID:
        raise ReportError(f'{DEFAULT_ID} is the built-in template')
    return template_root() / tid


def entries():
    """Every template folder, with its name or the reason it cannot be used."""
    out = []
    if not template_root().is_dir():
        return out
    with templates_locked() as root:
        for d in sorted(root.iterdir()):
            if not d.is_dir() or not TEMPLATE_ID.match(d.name):
                continue
            try:
                out.append({'id': d.name, 'name': load_template(d).name, 'error': ''})
            except ReportError as exc:
                out.append({'id': d.name, 'name': '', 'error': str(exc)})
    return out


def builtin():
    return {'id': '', 'version': 1, 'md': _read(DEFAULT_DIR, 'report.md'), 'html': _read(DEFAULT_DIR, 'report.html')}


def read(tid):
    """The sources of a saved template, readable even when they do not compile."""
    d = _dir(tid)
    if not template_root().is_dir():
        raise ReportError(f'no report template {tid!r}')
    with templates_locked():
        return _stored(tid, d)


def _stored(tid, d):
    if not d.is_dir():
        raise ReportError(f'no report template {tid!r}')
    try:
        version = json.loads(_read(d, 'template.json')).get('version', 1)
    except (ReportError, ValueError, AttributeError):
        version = 1
    return {'id': tid, 'version': version if type(version) is int and version >= 1 else 1,
            'md': _safe_read(d, 'report.md'), 'html': _safe_read(d, 'report.html')}


def _safe_read(d, name):
    try:
        return _read(d, name)
    except ReportError:
        return ''


def check(tid, version, md, html, *, sample=False):
    """Compile the sources and, with sample, render them with the newest run's data (if there is a run) so a
    template that would fail to publish is refused here. Only a user who may read runs gets sample, since a render
    error can quote the data. Raises ReportError with the reason."""
    for label, src in (('report.md', md), ('report.html', html)):
        if len(src.encode()) > MAX_TEMPLATE_BYTES:
            raise ReportError(f'{label} exceeds {MAX_TEMPLATE_BYTES} bytes')
    template = ReportTemplate(tid or 'preview', version, md, html)
    run = Run.objects.order_by('-pk').first() if sample else None
    if run is not None:
        try:
            preview(template, run)
        except ReportError as exc:
            raise ReportError(f'with run {run.key}\'s data: {exc}') from exc
    return template


def preview(template, run):
    """The run's current data rendered with template, without writing anything. A report that would fail the
    quality gate is shown as a draft."""
    snap = build(run)
    snap.draft = bool(snap.gate)
    return render(snap, template)


def save(actor, tid, version, md, html, *, new, sample=False):
    """Write the template's three files as one change: they are staged in a new folder that then takes the old
    one's place, so a failure never leaves a mix of old and new files. A changed template needs a higher version,
    because a report's id comes from the template's name and its data."""
    d = _dir(tid)
    check(tid, version, md, html, sample=sample)
    files = {'template.json': (json.dumps({'id': tid, 'version': version}) + '\n').encode(),
             'report.md': md.encode(), 'report.html': html.encode()}
    detail = {'version': version, 'new': new,
              **{f'{n}_sha256': hashlib.sha256(files[n]).hexdigest() for n in ('report.md', 'report.html')}}

    sha = ReportTemplate.content_sha256(md, html)

    def apply():
        d.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Recorded before the swap: a version once used keeps its content even if this save then fails.
        write_atomic(d.parent / HISTORY, (json.dumps({**_history(d.parent), tid: {'version': version, 'sha256': sha}},
                                                     sort_keys=True) + '\n').encode())
        stage = Path(tempfile.mkdtemp(dir=d.parent, prefix=f'.{tid}.new-'))
        try:
            for name in FILES:
                write_atomic(stage / name, files[name])
            if d.exists():
                old = d.parent / f'.{tid}.old-{secrets.token_hex(4)}'
                d.rename(old)
                try:
                    stage.rename(d)
                except BaseException:
                    old.rename(d)
                    raise
                shutil.rmtree(old, ignore_errors=True)
            else:
                stage.rename(d)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
    with templates_locked(write=True) as root:
        if new and d.exists():
            raise ReportError(f'a template {tid!r} already exists')
        seen = []
        if not new:
            stored = _stored(tid, d)
            seen.append((stored['version'], (stored['md'], stored['html']) == (md, html)))
        past = _history(root).get(tid)
        if isinstance(past, dict) and type(past.get('version')) is int:
            seen.append((past['version'], past.get('sha256') == sha))
        for v, same in seen:
            if version < v or (version == v and not same):
                raise ReportError(f'{tid} has been at version {v}; a changed template needs a higher version, so '
                                  'reports made with the earlier one keep their own name')
        Log(actor).do('report.template.save', tid, detail, apply)


def delete(actor, tid):
    d = _dir(tid)
    if not d.is_dir():
        raise ReportError(f'no report template {tid!r}')

    def apply():
        for name in FILES:
            (d / name).unlink(missing_ok=True)
        d.rmdir()
    with templates_locked(write=True):
        if not d.is_dir():
            raise ReportError(f'no report template {tid!r}')
        others = sorted(p.name for p in d.iterdir() if p.name not in FILES)
        if others:
            raise ReportError('the folder holds other files; remove them on the server first: '
                              + ', '.join(others[:5]))
        Log(actor).do('report.template.delete', tid, {}, apply)


def save_classification(actor, data):
    """Write already validated rules and categories to DATA_DIR/classification.json."""
    body = (json.dumps(data, ensure_ascii=False, indent=2) + '\n').encode()
    if len(body) > MAX_CLASSIFICATION_BYTES:
        raise ReportError(f'the classification is {len(body)} bytes when saved; the limit is '
                          f'{MAX_CLASSIFICATION_BYTES}')
    p = classification_path()
    detail = {'sha256': hashlib.sha256(body).hexdigest(), 'rules': len(data['rules']),
              'categories': len(data['categories'])}

    def apply():
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_atomic(p, body)
    Log(actor).do('report.classification.save', p.name, detail, apply)


def reset_classification(actor):
    p = classification_path()
    if not p.exists():
        raise ReportError('the built-in rules are already in use')
    Log(actor).do('report.classification.reset', p.name, {}, lambda: p.unlink())
