# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import io
import json
from unittest import mock

from django.core.management import CommandError, call_command
from django.test import SimpleTestCase

from . import client as artex
from . import contract

TASK = {'type': 'object', 'required': ['id'], 'properties': {
    'id': {'type': 'string'},
    'status': {'type': 'string', 'enum': ['running', 'done']},
    'n': {'type': 'integer', 'minimum': 1, 'maximum': 3},
    'note': {'type': ['string', 'null']},
}}
REF = {'$ref': '#/components/schemas/Task'}
PROBED = ('/api/health', '/api/tasks', '/api/intercept/pending', '/api/llm/profiles', '/api/llm/pool')
FULL = {'id': '1', 'name': 'x', 'status': 'running', 'paused': False, 'queued': False, 'turbo': False,
        'target_gate': True}


def problems(spec, schema, doc):
    out = []
    spec.validate(schema, json.loads(doc) if isinstance(doc, str) else doc, '$', out)
    return out


class SpecTests(SimpleTestCase):
    def test_spec_resolves(self):
        s = contract.load()
        for p in ('/api/health', '/api/tasks', '/api/tasks/{id}', '/api/exploration/findings',
                  '/api/exploration/findings/{fid}/retests', '/api/intercept/pending', '/api/tasks/{id}/goals',
                  '/api/tasks/{id}/outcome', '/api/exploration/activity', '/api/exploration/intents',
                  '/api/exploration/findings/{fid}', '/api/llm/profiles', '/api/llm/pool',
                  '/api/llm/records/by-model'):
            with self.subTest(p):
                s.response_schema(p, 'get', '200')
        refs = []

        def walk(v):
            if isinstance(v, dict):
                for k, val in v.items():
                    if k == '$ref' and isinstance(val, str):
                        refs.append(val)
                    walk(val)
            elif isinstance(v, list):
                for val in v:
                    walk(val)

        walk(s.root)
        self.assertTrue(refs)
        for r in refs:
            self.assertTrue(s.resolve(r)[1], f'unresolved {r}')
        for name in contract.BOARD_READS:
            self.assertTrue(s.resolve(f'#/components/schemas/{name}')[1], name)

    def test_missing_response(self):
        with self.assertRaises(artex.ArtexError):
            contract.load().response_schema('/api/nowhere', 'get', '200')


class ValidatorTests(SimpleTestCase):
    def setUp(self):
        self.s = contract.Spec({'components': {'schemas': {'Task': TASK}}})

    def test_valid(self):
        self.assertEqual(problems(self.s, REF, dict(FULL, n=2, note=None)), [])

    def test_mismatches(self):
        cases = [
            (dict(FULL, id=1), 'expected string'),
            (dict(FULL, status='gone'), 'not one of'),
            (dict(FULL, status='done', n=9), 'above'),
            (dict(FULL, status='done', n=0), 'below'),
            ('{"id":"1","name":"x","status":"done","paused":false,"queued":false,"turbo":false,'
             '"target_gate":true,"n":1.5}', 'expected integer'),
            (dict(FULL, n=True), 'expected integer, got boolean'),
            ({'id': '1', 'status': 'done'}, 'which the board reads'),
            ({'name': 'x'}, 'required field'),
            ([], 'expected object, got array'),
        ]
        for doc, want in cases:
            with self.subTest(doc=doc):
                self.assertIn(want, '\n'.join(problems(self.s, REF, doc)))

    def test_one_of(self):
        one_of = {'oneOf': [{'type': 'array'}, {'type': 'object', 'required': ['items']}]}
        self.assertEqual(problems(self.s, one_of, []), [])
        p = problems(self.s, one_of, {'x': 1})
        self.assertGreaterEqual(len(p), 2)
        self.assertIn('items', p[1])

    def test_unresolved_ref(self):
        self.assertIn('does not resolve', problems(self.s, {'$ref': '#/components/schemas/Nope'}, {})[0])

    def test_problem_cap(self):
        schema = {'type': 'array', 'items': {'type': 'string'}}
        self.assertEqual(len(problems(self.s, schema, [1] * 200)), contract.MAX_PROBLEMS)


def fake_client(responses):
    c = mock.Mock(spec=artex.Client)

    def get_json(segs, query=None):
        r = responses.get('/'.join(segs))
        if isinstance(r, Exception):
            raise r
        if r is None:
            raise artex.APIError('GET', '/api/' + '/'.join(segs), 404, 'Not Found')
        return r

    c.get_json.side_effect = get_json
    return c


class CheckTests(SimpleTestCase):
    def test_probes_without_task(self):
        c = fake_client({'health': {}, 'tasks': {}, 'intercept/pending': {}})
        checks = contract.check(c)
        self.assertEqual([x.name for x in checks], ['health', 'tasks', 'pending', 'llm-profiles', 'llm-pool'])
        self.assertEqual(c.get_json.call_count, 5)

    def test_invalid_task_id(self):
        with self.assertRaises(artex.InvalidID):
            contract.check(fake_client({}), '1/../2')

    def test_task_probes_first_finding(self):
        c = fake_client({'exploration/findings': {'items': [{'finding_id': 'x'}, {'finding_id': '42'}]}})
        names = [x.name for x in contract.check(c, '7')]
        self.assertEqual(names, ['health', 'tasks', 'pending', 'llm-profiles', 'llm-pool', 'task', 'goals',
                                 'outcome', 'activity', 'intents', 'findings', 'llm-usage', 'finding', 'retests'])
        c.get_json.assert_any_call(['llm', 'records', 'by-model'], {'task': '7'})
        c.get_json.assert_any_call(['exploration', 'findings', '42', 'retests'], None)
        c.get_json.assert_any_call(['exploration', 'findings'], {'task_id': '7', 'page': '1', 'limit': '5'})

    def test_error_recorded(self):
        checks = contract.check(fake_client({}))
        self.assertTrue(all(not x.ok and '404' in x.error for x in checks))
        self.assertEqual(checks[0].as_dict()['name'], 'health')


class CommandTests(SimpleTestCase):
    def run_command(self, client, *args):
        out = io.StringIO()
        with mock.patch.object(artex.Client, 'from_settings', return_value=client):
            call_command('contract', *args, stdout=out)
        return out.getvalue()

    def test_failure_exits_non_zero(self):
        with self.assertRaises(CommandError):
            self.run_command(fake_client({'health': artex.ArtexError('artex: \x1b[31mboom')}))

    def test_json_output(self):
        spec = contract.Spec({'paths': {p: {'get': {'responses': {'200': {'content': {'application/json': {
            'schema': {'type': 'object'}}}}}}} for p in PROBED}})
        c = fake_client({'health': {}, 'tasks': {}, 'intercept/pending': {}, 'llm/profiles': {}, 'llm/pool': {}})
        with mock.patch.object(contract, 'load', return_value=spec):
            out = self.run_command(c, '--json')
        self.assertEqual(json.loads(out), [{'name': n} for n in ('health', 'tasks', 'pending', 'llm-profiles',
                                                                  'llm-pool')])
