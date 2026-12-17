# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Traffic, assets, companies, the workspace and the LLM and command records. Raw contents (bodies, files, full
prompts) are read through the raw gate, which records who read what; replay sends live requests, so its target must
lie inside an open engagement."""

import base64
import hashlib
import unicodedata
import urllib.parse

from artex.client import MAX_UPLOAD, ArtexError, multipart
from core.text import has_control
from engagements.models import Engagement
from engagements.policy import allows_host, covering
from runs.models import Run

from ..gate import ident, raw, read, weaken, write
from .tasks import owner

MASK = '__masked__'
SECRET_KEYS = ('password', 'token', 'secret', 'cookie', 'api_key', 'key')
REPLAY_METHODS = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS')
MAX_REPLAY_BODY = 1 << 20
MAX_FILE = 4 << 20
COMPANY_KINDS = ('domain', 'ip', 'cidr', 'icp', 'keyword')
TRAFFIC_FILTERS = ('host', 'method', 'q', 'path', 'status', 'task_id', 'company', 'sort', 'order')


def _path(value):
    value = (value or '').strip()
    if len(value) > 1024 or has_control(value) or '\\' in value or any(p == '..' for p in value.split('/')):
        raise ArtexError('invalid workspace path')
    # ARTEX keeps folders out of the workspace by name with ASCII case folding, which a name such as tranſcripts
    # passes while a case-insensitive file system opens transcripts.
    if any(_segment(p) != p.lower().rstrip('. ') for p in value.split('/')):
        raise ArtexError('invalid workspace path: a name folds to another on a case-insensitive file system')
    return value


TASK_FOLDERS = (('tasks',), ('spill', 'tasks'))  # where ARTEX keeps a task's files and its spilled outputs


def _segment(name):
    # As a case-insensitive file system may match it: folded as Unicode folds case (ſ is s), more widely than
    # str.lower, with trailing dots and spaces dropped as Windows drops them.
    return unicodedata.normalize('NFKC', name).casefold().rstrip('. ')


def _keeps_evidence(path, whole):
    """Whether path holds run evidence in ARTEX's data dir: the finding evidence store, or the files or spilled
    outputs of a task a run owns. whole also counts the folders above them."""
    segs = [s for s in map(_segment, path.split('/')) if s not in ('', '.')]
    if not segs:
        return whole
    if segs[0] == 'evidence':
        return True
    for base in TASK_FOLDERS:
        if tuple(segs[:len(base)]) == base[:len(segs)]:
            if len(segs) <= len(base):
                return whole
            return owner(segs[len(base)]) is not None
    return False


def _real_file(path, client):
    """Where ARTEX writes path when it already exists: it follows a link in the last name too, and its read reports
    the real path. '' when there is nothing there to read."""
    try:
        r = read(lambda c: c.call('GET', ['workspace', 'read'], {'path': path}), client)
    except ArtexError:
        return ''
    return str(r.get('path') or '') if isinstance(r, dict) else ''


def _real(path, client):
    """path with its folders as ARTEX resolves them, which may run through links: ARTEX lists a folder under its
    real path, so the nearest one that exists is read back and the rest appended. The last name stays as given:
    ARTEX removes a link as a link; a write is checked against _real_file as well."""
    segs = [s for s in path.split('/') if s not in ('', '.')]
    if not segs:
        return ''
    parent, rest = segs[:-1], segs[-1:]
    while True:
        try:
            r = read(lambda c, p='/'.join(parent): c.call('GET', ['workspace', 'list'], {'path': p}), client)
            break
        except ArtexError:
            if not parent:
                raise
            rest.insert(0, parent.pop())
    base = str(r.get('path') or '') if isinstance(r, dict) else ''
    return '/'.join(filter(None, [base, *rest]))


def _writable(path, client=None, *, whole=False, name=''):
    """Refuse a change to run evidence, by the path as given and as ARTEX will resolve it. A link swapped in
    between this check and the change is not seen."""
    target = '/'.join(filter(None, (path, name)))
    resolved = [target, _real(target, client)]
    if not whole:
        resolved.append(_real_file(target, client))
    for p in resolved:
        if _keeps_evidence(p, whole):
            raise ArtexError(f'{target or "the workspace root"} holds run evidence, which the console does not '
                             'change')
    return path


# Traffic.

def traffic(filters, page=1, client=None):
    q = {k: str(filters.get(k) or '')[:500] for k in TRAFFIC_FILTERS} | {'page': page - 1, 'size': 50}
    return read(lambda c: c.call('GET', ['traffic'], q), client)


def traffic_hosts(client=None):
    return read(lambda c: c.call('GET', ['traffic', 'hosts']), client)


def exchange(actor, exchange_id, client=None):
    """One request and response with their bodies: raw, so the reading is recorded."""
    return raw(actor, 'traffic.exchange', ident(exchange_id), {},
               lambda c: c.call('GET', ['traffic', 'exchange'], {'id': ident(exchange_id)}), client)


def export_har(actor, filters, out, client=None):
    q = {k: str(filters.get(k) or '')[:500] for k in TRAFFIC_FILTERS}
    return raw(actor, 'traffic.export', 'har', {k: v for k, v in q.items() if v},
               lambda c: c.download(['traffic', 'export', 'har'], out, q, accept='application/json'), client)


def import_har(actor, data, client=None):
    if len(data) > MAX_UPLOAD:
        raise ArtexError(f'a HAR file is at most {MAX_UPLOAD >> 20} MiB')
    return write(actor, 'traffic.import', 'har', {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)},
                 lambda c: c.send('POST', ['traffic', 'import', 'har'], data, 'application/json'), client)


def _run_host(host):
    """Whether a board run tested host, by its targets or its engagement's scope, so its traffic is evidence."""
    for run in Run.objects.only('base_url', 'hosts'):
        if host == (urllib.parse.urlsplit(run.base_url).hostname or '') or host in (run.hosts or []):
            return True
    for e in Engagement.objects.filter(slug__in=Run.objects.values('engagement')):
        try:
            if allows_host(e, host):
                return True
        except ValueError:
            return True
    return False


def delete_traffic(actor, host=None, everything=False, reason='', client=None):
    """A host a run tested keeps its traffic. Deleting everything cannot spare a run's, so it is a guardrail change
    with a reason."""
    if everything:
        return weaken(actor, 'traffic.delete_all', 'traffic', reason, {},
                      lambda c: c.call('DELETE', ['traffic', 'all']), client)
    host = (host or '').strip().lower().rstrip('.')
    if not host or len(host) > 253 or has_control(host):
        raise ArtexError('name a host')
    if _run_host(host):
        raise ArtexError(f'{host} was tested by a board run, whose evidence its traffic is')
    return write(actor, 'traffic.delete', host, {},
                 lambda c: c.call('DELETE', ['traffic', 'hosts'], body={'hosts': [host]}), client)


def replay(actor, method, url, headers, body, apply_rules=True, client=None):
    """Send one request again. ARTEX does not gate replays, so the board does: the host must lie inside an open,
    authorised engagement."""
    if method not in REPLAY_METHODS:
        raise ArtexError('unsupported method')
    parts = urllib.parse.urlsplit(url or '')
    if parts.scheme not in ('http', 'https') or not parts.hostname or has_control(url) or len(url) > 8192:
        raise ArtexError('give an http or https URL')
    e = covering('host', parts.hostname)
    if e is None:
        raise ArtexError(f'{parts.hostname} is not inside any open engagement; replay is refused')
    rows = []
    for raw_line in (headers or '').splitlines():
        if not raw_line.strip():
            continue
        name, sep, value = raw_line.partition(':')
        if not sep or not name.strip() or has_control(raw_line):
            raise ArtexError(f'header line {raw_line[:40]!r} is not "Name: value"')
        rows.append({'name': name.strip(), 'value': value.strip()})
    data = (body or '').encode()
    if len(data) > MAX_REPLAY_BODY:
        raise ArtexError('the body is at most 1 MiB')
    req = {'method': method, 'url': url, 'headers': rows, 'body': base64.b64encode(data).decode(),
           'body_base64': True, 'apply_rules': bool(apply_rules)}
    detail = {'engagement': e.slug, 'method': method, 'url': url[:500], 'headers': len(rows),
              'body_sha256': hashlib.sha256(data).hexdigest()}
    return write(actor, 'traffic.replay', parts.hostname, detail,
                 lambda c: c.call('POST', ['traffic', 'replay'], body=req), client)


# Assets and companies.

def mask(value):
    """Asset auth entries come back from ARTEX in clear; the board never shows them."""
    if isinstance(value, dict):
        return {k: (MASK if k.lower() in SECRET_KEYS and v else mask(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [mask(v) for v in value]
    return value


def assets(kind='', company='', task='', dsl='', offset=0, client=None):
    q = {'type': kind, 'company_id': company, 'task_id': task, 'dsl': dsl[:2000], 'limit': 50, 'offset': offset}
    r = mask(read(lambda c: c.call('GET', ['assets'], q), client))
    # ARTEX keeps logins as free-form objects, so every value in them is hidden, whatever its key.
    for a in (r.get('assets') or []) if isinstance(r, dict) else []:
        if isinstance(a, dict) and isinstance(a.get('auth'), list):
            a['auth'] = [{k: MASK for k in e} if isinstance(e, dict) else MASK for e in a['auth']]
    return r


def asset_counts(client=None):
    return read(lambda c: c.call('GET', ['assets', 'counts']), client)


def delete_assets(actor, ids, client=None):
    numbers = [int(ident(i)) for i in ids][:500]
    if not numbers:
        raise ArtexError('choose at least one asset')
    return write(actor, 'asset.delete', ','.join(map(str, numbers[:20])), {'count': len(numbers)},
                 lambda c: c.call('DELETE', ['assets'], body={'ids': numbers}), client)


def companies(client=None):
    r = read(lambda c: c.call('GET', ['companies']), client)
    return r if isinstance(r, list) else []


def scope_rows_loosen(rows):
    """Company scope may open sandbox egress. Rows inside an open engagement are ordinary; anything else is a
    guardrail change."""
    for r in rows:
        kind, value = r.get('kind'), str(r.get('value') or '')
        if kind not in ('domain', 'ip', 'cidr') or covering(kind, value) is None:
            return True
    return False


def parse_scope(text):
    rows = []
    for raw_line in (text or '').splitlines():
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        kind, _, value = raw_line.partition(' ')
        if kind not in COMPANY_KINDS or not value.strip() or has_control(raw_line) or len(raw_line) > 500:
            raise ArtexError(f'scope line {raw_line[:40]!r} is not "<{"|".join(COMPANY_KINDS)}> <value>"')
        rows.append({'kind': kind, 'value': value.strip()})
    return rows


def create_company(actor, name, rows, reason='', client=None):
    body = {'name': name, 'scope': rows}
    fn = (lambda c: c.call('POST', ['companies'], body=body))
    if scope_rows_loosen(rows):
        return weaken(actor, 'company.create', name, reason, {'scope': len(rows)}, fn, client)
    return write(actor, 'company.create', name, {'scope': len(rows)}, fn, client)


def add_company_scope(actor, company_id, rows, reset=False, reason='', client=None):
    body = {'scope': rows, 'reason': reason or 'operator', 'reset': bool(reset)}
    detail = {'rows': [f'{r["kind"]} {r["value"]}' for r in rows][:50], 'reset': bool(reset)}
    fn = (lambda c: c.call('POST', ['companies', ident(company_id), 'scope'], body=body))
    if scope_rows_loosen(rows):
        return weaken(actor, 'company.scope', ident(company_id), reason, detail, fn, client)
    return write(actor, 'company.scope', ident(company_id), detail, fn, client)


def delete_company(actor, company_id, with_assets=False, client=None):
    return write(actor, 'company.delete', ident(company_id), {'assets': bool(with_assets)},
                 lambda c: c.call('DELETE', ['companies', ident(company_id)],
                                  body={'delete_assets': bool(with_assets)}), client)


# The workspace.

def ws_list(path='', client=None):
    return read(lambda c: c.call('GET', ['workspace', 'list'], {'path': _path(path)}), client)


def ws_read(actor, path, client=None):
    path = _path(path)
    return raw(actor, 'workspace.read', path, {}, lambda c: c.call('GET', ['workspace', 'read'], {'path': path}),
               client)


def ws_download(actor, path, out, client=None):
    path = _path(path)
    return raw(actor, 'workspace.download', path, {},
               lambda c: c.download(['workspace', 'download'], out, {'path': path}), client)


def ws_write(actor, path, content, client=None):
    path = _path(path)
    if not path or len(content.encode()) > MAX_FILE:
        raise ArtexError(f'name the file; its content is at most {MAX_FILE >> 20} MiB')
    _writable(path, client)
    return write(actor, 'workspace.write', path, {'sha256': hashlib.sha256(content.encode()).hexdigest()},
                 lambda c: c.call('POST', ['workspace', 'write'], body={'path': path, 'content': content}), client)


def ws_mkdir(actor, path, client=None):
    path = _writable(_path(path), client)
    return write(actor, 'workspace.mkdir', path, {},
                 lambda c: c.call('POST', ['workspace', 'mkdir'], body={'path': path}), client)


def ws_delete(actor, path, client=None):
    path = _path(path)
    if not path:
        raise ArtexError('the workspace root cannot be deleted')
    _writable(path, client, whole=True)
    return write(actor, 'workspace.delete', path, {},
                 lambda c: c.call('DELETE', ['workspace', 'delete'], {'path': path}), client)


def ws_upload(actor, path, name, data, client=None):
    path = _path(path)
    if len(data) > MAX_UPLOAD:
        raise ArtexError(f'a file is at most {MAX_UPLOAD >> 20} MiB')
    _writable(path, client, name=name)
    body, ctype = multipart(files={'file': (name, data)})
    return write(actor, 'workspace.upload', f'{path}/{name}',
                 {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)},
                 lambda c: c.send('POST', ['workspace', 'upload'], body, ctype, {'path': path}), client)


# Records.

def llm_records(task='', model='', page=1, client=None):
    r = read(lambda c: c.call('GET', ['llm', 'records'], {'task': task, 'model': model, 'page': page - 1,
                                                         'size': 50}), client)
    for rec in r.get('records') or []:
        rec.pop('request_body', None)
        rec.pop('response_body', None)
    return r


def llm_record(actor, record_id, client=None):
    return raw(actor, 'llm.record', ident(record_id), {},
               lambda c: c.call('GET', ['llm', 'records', ident(record_id)]), client)


def delete_llm_records(actor, task, client=None):
    if run := owner(ident(task)):
        raise ArtexError(f'task {task} belongs to run {run.key}, whose evidence its model records are')
    return write(actor, 'llm.records.delete', ident(task), {},
                 lambda c: c.call('DELETE', ['llm', 'records'], {'task': ident(task)}), client)


def commands(task='', q='', page=1, client=None):
    return read(lambda c: c.call('GET', ['commands'], {'task': task, 'q': q[:200], 'page': page - 1, 'size': 50}),
                client)


def command_stats(client=None):
    return read(lambda c: c.call('GET', ['commands', 'stats']), client).get('stats') or []


def logs(limit=500, client=None):
    return read(lambda c: c.call('GET', ['logs', 'history'], {'limit': limit}), client)


# Rewrite rules and tamper hooks change what the proxy sends and receives.

TRAFFIC_RULES = {'rewrite': ('rewrite-rules', 'rules'), 'hook': ('hooks', 'hooks')}


def traffic_rules(kind, client=None):
    route, key = TRAFFIC_RULES[kind]
    r = read(lambda c: c.call('GET', ['traffic', route]), client)
    return r.get(key) or [], r


def save_traffic_rule(actor, kind, body, rule_id=None, client=None):
    if not isinstance(body, dict):
        raise ArtexError('a rule is a JSON object')
    route, _ = TRAFFIC_RULES[kind]
    segs = ['traffic', route, *([ident(rule_id)] if rule_id else [])]
    return write(actor, f'traffic.{kind}.save', str(rule_id or body.get('name') or ''),
                 {'name': str(body.get('name') or '')[:200], 'enabled': bool(body.get('enabled'))},
                 lambda c: c.call('PUT' if rule_id else 'POST', segs, body=body), client)


def traffic_rule_action(actor, kind, rule_id, action, version=None, client=None):
    route, _ = TRAFFIC_RULES[kind]
    base = ['traffic', route, ident(rule_id)]
    calls = {
        'enable': lambda c: c.call('POST', [*base, 'toggle'], body={'enabled': True}),
        'disable': lambda c: c.call('POST', [*base, 'toggle'], body={'enabled': False}),
        'delete': lambda c: c.call('DELETE', base),
    }
    if kind == 'hook' and action == 'rollback':
        calls['rollback'] = lambda c: c.call('POST', [*base, 'rollback'], body={'version': int(version)})
    if action not in calls:
        raise ArtexError(f'unknown action {action!r}')
    return write(actor, f'traffic.{kind}.{action}', ident(rule_id), {'version': version} if version else {},
                 calls[action], client)


def hook_versions(rule_id, client=None):
    return read(lambda c: c.call('GET', ['traffic', 'hooks', ident(rule_id), 'versions']), client)
