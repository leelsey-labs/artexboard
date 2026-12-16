# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Live ARTEX responses checked against the board's copy of the control spec (contract.json). ARTEX has no
versioned API, so after an upgrade this is how the board notices a changed field before it acts on it.

The validator covers the JSON Schema keywords the spec uses: $ref, type (with "null"), enum, const, required,
properties, items, oneOf, minimum and maximum. Fields the board itself reads are required on top of that."""

import dataclasses
import functools
import json
from pathlib import Path

from . import client as artex

SPEC_PATH = Path(__file__).with_name('contract.json')
MAX_PROBLEMS = 50

# Per schema, the fields the board's code depends on.
BOARD_READS = {
    'Task': ('id', 'name', 'status', 'paused', 'queued', 'turbo', 'target_gate'),
    'Goal': ('id', 'state'),
    'Finding': ('finding_id', 'severity', 'status', 'vulnclass', 'evidence_version', 'verification_status',
                'report_stale'),
    'PendingApproval': ('id', 'tool_name', 'tool_input', 'status'),
    'Activity': ('seq', 'intent_id', 'kind', 'summary'),
    'FindingRetest': ('id', 'status', 'verdict'),
    'IntentNode': ('id', 'state'),
}


@dataclasses.dataclass
class Check:
    """One probed endpoint and what did not match."""

    name: str
    problems: list = dataclasses.field(default_factory=list)
    error: str = ''

    @property
    def ok(self):
        return not self.error and not self.problems

    def as_dict(self):
        d = {'name': self.name}
        if self.problems:
            d['problems'] = self.problems
        if self.error:
            d['error'] = self.error
        return d


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _fmt(v):
    """Go's %v, so spec and response values compare and print alike."""
    if v is None:
        return '<nil>'
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, float) and v.is_integer() and abs(v) < 1e21:
        return str(int(v))
    if isinstance(v, list):
        return '[' + ' '.join(_fmt(x) for x in v) + ']'
    if isinstance(v, dict):
        return 'map[' + ' '.join(f'{k}:{_fmt(x)}' for k, x in sorted(v.items())) + ']'
    return str(v)


def _truncate(s):
    return s[:80] + '…' if len(s) > 80 else s


def _kind(v):
    if v is None:
        return 'null'
    if isinstance(v, dict):
        return 'object'
    if isinstance(v, list):
        return 'array'
    if isinstance(v, str):
        return 'string'
    if isinstance(v, bool):
        return 'boolean'
    if isinstance(v, int):
        return 'integer'
    if isinstance(v, float):
        return 'number'
    return type(v).__name__


def _one_type(t, v):
    k = _kind(v)
    if t == 'number':
        return k in ('integer', 'number')
    return t == k


def _type_matches(t, v):
    if isinstance(t, str):
        return _one_type(t, v)
    if isinstance(t, list):
        return any(isinstance(x, str) and _one_type(x, v) for x in t)
    return True


def _dig(v, *keys):
    for k in keys:
        if not isinstance(v, dict) or k not in v:
            return None, False
        v = v[k]
    return v, True


class Spec:
    def __init__(self, root):
        self.root = root

    def resolve(self, ref):
        if not isinstance(ref, str) or not ref.startswith('#/'):
            return None, False
        return _dig(self.root, *ref[2:].split('/'))

    def response_schema(self, path, method, status):
        """Raises artex.ArtexError when the spec does not describe the response."""
        where = f'{method.upper()} {path} {status}'
        resp, ok = _dig(self.root, 'paths', path, method, 'responses', status)
        if not ok:
            raise artex.ArtexError(f'contract: spec has no {where} response')
        if isinstance(resp, dict) and isinstance(resp.get('$ref'), str):
            ref = resp['$ref']
            resp, ok = self.resolve(ref)
            if not ok:
                raise artex.ArtexError(f'contract: unresolved {ref}')
        schema, ok = _dig(resp, 'content', 'application/json', 'schema')
        if not ok:
            raise artex.ArtexError(f'contract: {where} has no JSON schema')
        return schema

    def validate(self, schema, v, at, out):
        """Append to out what in v does not match schema, up to MAX_PROBLEMS."""
        if len(out) >= MAX_PROBLEMS or not isinstance(schema, dict):
            return
        if isinstance(schema.get('$ref'), str):
            ref = schema['$ref']
            target, ok = self.resolve(ref)
            if not ok:
                out.append(f'{at}: spec reference {ref} does not resolve')
                return
            self.validate(target, v, at, out)
            if isinstance(v, dict):
                for f in BOARD_READS.get(ref.rsplit('/', 1)[-1], ()):
                    if f not in v:
                        out.append(f'{at}: field {json.dumps(f)}, which the board reads, is missing')
            return
        if isinstance(schema.get('oneOf'), list):
            alts = schema['oneOf']
            matched, best, nearest = 0, -1, []
            for alt in alts:
                probs = []
                self.validate(alt, v, at, probs)
                if not probs:
                    matched += 1
                    continue
                # A shape of the wrong type explains the least.
                score = len(probs) + (MAX_PROBLEMS if probs[0].startswith(f'{at}: expected ') else 0)
                if best < 0 or score < best:
                    best, nearest = score, probs
            if matched != 1:
                out.append(f'{at}: matches {matched} of the {len(alts)} allowed shapes')
            if matched == 0:
                out.extend(nearest)
            return
        if 'type' in schema and not _type_matches(schema['type'], v):
            out.append(f'{at}: expected {_fmt(schema["type"])}, got {_kind(v)}')
            return
        if 'const' in schema and _fmt(schema['const']) != _fmt(v):
            out.append(f'{at}: expected {_fmt(schema["const"])}')
        enum = schema.get('enum')
        if isinstance(enum, list) and v is not None and _fmt(v) not in [_fmt(e) for e in enum]:
            out.append(f'{at}: value {json.dumps(_truncate(_fmt(v)), ensure_ascii=False)} is not one of {_fmt(enum)}')
        if _is_num(v):
            lo, hi = schema.get('minimum'), schema.get('maximum')
            if _is_num(lo) and v < lo:
                out.append(f'{at}: {_fmt(v)} is below {_fmt(lo)}')
            if _is_num(hi) and v > hi:
                out.append(f'{at}: {_fmt(v)} is above {_fmt(hi)}')
        if isinstance(v, dict):
            if isinstance(schema.get('required'), list):
                for r in schema['required']:
                    if _fmt(r) not in v:
                        out.append(f'{at}: required field {json.dumps(_fmt(r))} is missing')
            props = schema.get('properties')
            if isinstance(props, dict):
                for k in sorted(props):
                    if k in v:
                        self.validate(props[k], v[k], f'{at}.{k}', out)
        elif isinstance(v, list) and 'items' in schema:
            for i, item in enumerate(v):
                self.validate(schema['items'], item, f'{at}[{i}]', out)


@functools.cache
def load():
    """The board's copy of the control spec."""
    with open(SPEC_PATH, encoding='utf-8') as f:
        return Spec(json.load(f))


def _first_finding_id(v):
    if not isinstance(v, dict) or not isinstance(v.get('items'), list):
        return ''
    for f in v['items']:
        if isinstance(f, dict) and artex.valid_id(f.get('finding_id')):
            return f['finding_id']
    return ''


def _probe(c, spec, name, path, segs, query=None, status='200'):
    chk = Check(name)
    try:
        v = c.get_json(segs, query)
        schema = spec.response_schema(path, 'get', status)
    except artex.ArtexError as exc:
        chk.error = str(exc)
        return chk, None
    spec.validate(schema, v, '$', chk.problems)
    return chk, v


def check(c, task_id='', spec=None):
    """Probe the read-only endpoints the board uses and return a Check per endpoint. With a task id it also probes
    that task's goals, outcome, activity, intents, findings, token use and the first finding with its retests."""
    spec = spec or load()
    probes = [
        ('health', '/api/health', ['health'], None),
        ('tasks', '/api/tasks', ['tasks'], None),
        ('pending', '/api/intercept/pending', ['intercept', 'pending'], None),
        ('llm-profiles', '/api/llm/profiles', ['llm', 'profiles'], None),
        ('llm-pool', '/api/llm/pool', ['llm', 'pool'], None),
    ]
    if task_id:
        if not artex.valid_id(task_id):
            raise artex.InvalidID()
        probes += [
            ('task', '/api/tasks/{id}', ['tasks', task_id], None),
            ('goals', '/api/tasks/{id}/goals', ['tasks', task_id, 'goals'], None),
            ('outcome', '/api/tasks/{id}/outcome', ['tasks', task_id, 'outcome'], None),
            ('activity', '/api/exploration/activity', ['exploration', 'activity'], {'task': task_id, 'limit': '50'}),
            ('intents', '/api/exploration/intents', ['exploration', 'intents'],
             {'task': task_id, 'page': '1', 'limit': '50'}),
            ('findings', '/api/exploration/findings', ['exploration', 'findings'],
             {'task_id': task_id, 'page': '1', 'limit': '5'}),
            ('llm-usage', '/api/llm/records/by-model', ['llm', 'records', 'by-model'], {'task': task_id}),
        ]
    out, first_finding = [], ''
    for name, path, segs, query in probes:
        chk, v = _probe(c, spec, name, path, segs, query)
        out.append(chk)
        if name == 'findings' and not chk.error:
            first_finding = _first_finding_id(v)
    if first_finding:
        for name, path, segs in (
            ('finding', '/api/exploration/findings/{fid}', ['exploration', 'findings', first_finding]),
            ('retests', '/api/exploration/findings/{fid}/retests', ['exploration', 'findings', first_finding,
                                                                     'retests']),
        ):
            out.append(_probe(c, spec, name, path, segs)[0])
    return out
