# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json

from django.contrib.auth.models import Permission, User
from django.test import TestCase
from django.urls import reverse

from audit.log import read_tail
from runs.models import Finding
from runs.services import InvalidInput, triage

from . import classify, library
from .snapshot import ReportError, build
from .tests import TempDataMixin, make_finding, make_run

CUSTOM = {'categories': ['Web', 'Auth'],
          'rules': [{'keywords': ['SQL Injection'], 'cwe': ['CWE-89'], 'category': 'Web'},
                    {'keywords': ['login bypass'], 'owasp': ['A07:2021'], 'category': 'Auth'}]}


class ClassificationTests(TempDataMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.run = make_run()
        make_finding(self.run, '1', 'high', 'confirmed', 1, True)  # sql injection
        make_finding(self.run, '2', 'low', 'confirmed', 1, True, vulnclass='Login-Bypass via header')
        make_finding(self.run, '3', 'low', 'confirmed', 1, True, vulnclass='odd thing')

    def test_builtin(self):
        self.assertEqual(classify.suggest('Blind SQLi'), (['CWE-89'], ['A03:2021'], 'Injection'))
        s = build(self.run)
        self.assertEqual(s['findings'][0]['category'], 'Injection')
        self.assertEqual([c['name'] for c in s['categories']], ['Injection', 'Uncategorised'])

    def test_validate(self):
        for bad in ({}, {'categories': [], 'rules': [{'keywords': ['x']}]},
                    {'categories': ['A'], 'rules': [{'keywords': ['x'], 'category': 'B'}]},
                    {'categories': ['A', 'A'], 'rules': []},
                    {'categories': ['<b>'], 'rules': []},
                    {'categories': [], 'rules': [{'keywords': ['!!'], 'cwe': ['CWE-1']}]},
                    {'categories': [], 'rules': [{'keywords': ['x'], 'cwe': ['89']}]},
                    {'categories': [], 'rules': [{'keywords': ['x'], 'cwe': ['CWE-1'], 'extra': 1}]},
                    {'categories': ['A'], 'rules': [{'keywords': ['x'], 'cwe': ['CWE-1'], 'category': []}]},
                    {'categories': ['A'], 'rules': [{'keywords': ['x'], 'cwe': ['CWE-1'], 'category': None}]},
                    {'categories': [], 'rules': [{'keywords': ['x' * 201], 'cwe': ['CWE-1']}]},
                    {'categories': ['uncategorised'], 'rules': []}):
            with self.assertRaises(ValueError, msg=bad):
                classify.validate(bad)
        self.assertEqual(classify.validate(CUSTOM)['rules'][0]['keywords'], ['sql injection'])

    def test_custom_and_triage(self):
        classify.path().write_text(json.dumps(CUSTOM))
        s = build(self.run)
        got = {f['id']: (f['category'], f['category_source']) for f in s['findings']}
        self.assertEqual(got, {'1': ('Web', 'suggested'), '2': ('Auth', 'suggested'), '3': ('', 'none')})
        self.assertEqual(s['categories'], [{'name': 'Web', 'findings': ['1']}, {'name': 'Auth', 'findings': ['2']},
                                           {'name': 'Uncategorised', 'findings': ['3']}])
        with self.assertRaises(InvalidInput):
            triage('alice', self.run.key, '3', category='Nope')
        triage('alice', self.run.key, '3', category='Auth')
        self.assertEqual(Finding.objects.get(run=self.run, finding_id='3').category, 'Auth')
        self.assertEqual(build(self.run)['categories'][1], {'name': 'Auth', 'findings': ['2', '3']})
        triage('alice', self.run.key, '3', category='')
        self.assertEqual(Finding.objects.get(run=self.run, finding_id='3').category, '')
        classify.path().write_text('{"categories": 1}')
        with self.assertRaises(ReportError):
            build(self.run)

    def test_page(self):
        user = User.objects.create_user('pub', is_staff=True)
        self.client.force_login(user)
        url = reverse('reports:classification')
        self.assertEqual(self.client.get(url).status_code, 403)
        user.user_permissions.add(Permission.objects.get(codename='publish_report', content_type__app_label='runs'))
        self.assertContains(self.client.get(url), 'Injection')
        self.assertEqual(self.client.post(url, {'data': '{"categories": [], "rules": "x"}'}).status_code, 400)
        self.assertEqual(self.client.post(url, {'data': 'not json'}).status_code, 400)
        self.assertEqual(self.client.post(url, {'data': '[' * 200000}).status_code, 400)
        big = classify.validate({'categories': [], 'rules': [
            {'keywords': [f'k{i} {j} ' + 'w' * 150 for j in range(50)], 'cwe': ['CWE-1']} for i in range(500)]})
        with self.assertRaises(ReportError):
            library.save_classification('alice', big)
        self.assertFalse(classify.path().exists())
        self.assertFalse(classify.path().exists())
        self.assertRedirects(self.client.post(url, {'data': json.dumps(CUSTOM)}), url)
        self.assertEqual(json.loads(classify.path().read_text())['categories'], ['Web', 'Auth'])
        self.assertRedirects(self.client.post(url, {'action': 'reset'}), url)
        self.assertFalse(classify.path().exists())
        self.assertRedirects(self.client.post(url, {'action': 'reset'}), url)  # nothing to reset: a message
        self.assertEqual([e['action'] for e in read_tail() if e['phase'] == 'ok'],
                         ['report.classification.reset', 'report.classification.save'])

    def test_triage_page(self):
        classify.path().write_text(json.dumps(CUSTOM))
        user = User.objects.create_user('t', is_staff=True)
        user.user_permissions.add(Permission.objects.get(codename='change_finding'))
        self.client.force_login(user)
        f = Finding.objects.get(run=self.run, finding_id='1')
        url = reverse('runs:triage', args=[f.pk])
        self.assertContains(self.client.get(url), '<option value="Auth">Auth</option>', html=True)
        self.client.post(url, {'category': 'Web'})
        f.refresh_from_db()
        self.assertEqual(f.category, 'Web')
        self.client.post(url, {'category': '-'})
        f.refresh_from_db()
        self.assertEqual(f.category, '')
