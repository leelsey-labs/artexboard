# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json
import os
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from django.contrib.auth.models import Permission, User
from django.test import TestCase, override_settings
from django.urls import reverse

from audit.log import read_tail
from runs.models import CheckProfile, EvidencePackage, Finding, FindingRevision, Run

from .classify import classify, valid_cwe, valid_owasp
from .cvss import CVSSError, cvss_rating, cvss_score
from .models import Report
from .publish import GateFailed, publish
from .render import default_template, load_template, render, report_id
from .snapshot import PARTS, ReportError, build, parts, sections
from .render import ReportTemplate
from .templatetags.report_filters import md_block, md_code

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
FULL_REPORT = '## Evidence\nseen\n## Reproduction steps\n1. send\n## Remediation\nfix it\n'


class CVSSTests(TestCase):
    def test_scores(self):
        cases = {
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H': 9.8,
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H': 10.0,
            'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N': 4.3,
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N': 6.1,
            'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N': 0,
            'CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:C/C:L/I:N/A:N': 1.8,
        }
        for vector, want in cases.items():
            self.assertEqual(cvss_score(vector), want, vector)
        for bad in (
            'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H',
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F',
            'CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            'CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        ):
            with self.assertRaises(CVSSError, msg=bad):
                cvss_score(bad)
        self.assertEqual((cvss_rating(9.8), cvss_rating(4.3), cvss_rating(0)), ('critical', 'medium', 'none'))


class ClassifyTests(TestCase):
    def test_classify(self):
        cases = {
            'SQL Injection': 'CWE-89',
            'NoSQL injection (Mongo)': 'CWE-943',
            'Reflected XSS': 'CWE-79',
            'IDOR on /api/orders': 'CWE-639',
            'Server-Side Request Forgery': 'CWE-918',
            'something nobody has heard of': '',
        }
        for text, want in cases.items():
            cwe, _ = classify(text)
            self.assertEqual(cwe[0] if cwe else '', want, text)
        self.assertTrue(valid_cwe('CWE-89'))
        self.assertFalse(valid_cwe('CWE-0') or valid_cwe('89') or valid_cwe('CWE-89\n'))
        self.assertTrue(valid_owasp('A03:2021') and valid_owasp('API10:2023'))
        self.assertFalse(valid_owasp('A11:2021'))


class MarkdownTests(TestCase):
    def test_sections_ignore_headings_in_fences(self):
        got = sections('intro\n## One\nbody\n```\n# not a heading\n```\n### Two ##\nmore\n')
        self.assertEqual([s['title'] for s in got], ['Details', 'One', 'Two'])
        self.assertIn('# not a heading', got[1]['body'])

    def test_escaping(self):
        self.assertEqual(md_code('a `b` c'), '``a `b` c``')
        self.assertEqual(md_code('`x`'), '`` `x` ``')
        self.assertNotIn('\n', md_code('line\n[x](javascript:1)'))
        self.assertEqual(md_code(''), '–')
        block = md_block('x\n````\ny')
        self.assertTrue(block.startswith('`````text\n') and block.endswith('\n`````'))
        self.assertEqual(md_block('  \n'), '_(empty)_')


def make_run(key='abcdef0123456789', state=Run.State.INGESTED, engagement='acme'):
    profile, _ = CheckProfile.objects.get_or_create(slug='web', version=1,
                                                    defaults={'timeout_seconds': 3600, 'goal_template': 'x'})
    return Run.objects.create(
        key=key, profile=profile, base_url='https://app.example.test', hosts=['app.example.test'],
        engagement=engagement, request={'turbo': False, 'target_gate': True, 'timeout_seconds': 3600},
        started_by='tester', state=state, task_id='42',
        live={'guards_ok': True, 'synced_at': '1970-01-01T00:00:01Z'})


def make_finding(run, id, sev, status, ev_version, with_evidence, **extra):
    data = {'finding_id': id, 'name': 'f' + id, 'vulnclass': 'sql injection', 'severity': sev, 'status': status,
            'evidence_version': ev_version, 'verification_status': 'verified', 'report': FULL_REPORT, **extra}
    f = Finding.objects.create(run=run, finding_id=id, fingerprint='fp-' + id, data=data)
    FindingRevision.objects.create(finding=f, rev=1, captured_at=EPOCH, hash='0' * 64, data=data)
    if with_evidence:
        EvidencePackage.objects.create(finding=f, sha256='a' * 64, size=2048, evidence_version=ev_version,
                                       fetched_at=EPOCH, verify='pass')
    return f


class TempDataMixin:
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data_dir = tmp / 'data'
        self.data_dir.mkdir()
        self.enterContext(override_settings(DATA_DIR=self.data_dir, AUDIT_LOG=tmp / 'audit.jsonl'))


class SnapshotTests(TestCase):
    def test_gate_and_ordering(self):
        run = make_run()
        f1 = make_finding(run, '1', 'low', 'confirmed', 1, True)
        make_finding(run, '2', 'critical', 'confirmed', 1, True)
        make_finding(run, '3', 'high', 'false_positive', 1, False)
        s = build(run)
        self.assertEqual(s.gate, [])
        self.assertEqual(s['findings'][0]['id'], '2')
        self.assertEqual(len(s['excluded']), 1)
        self.assertEqual(s['counts']['critical'], 1)
        f1.evidence.update(evidence_version=0)
        run.state = Run.State.ACTIVE
        run.live['guards_ok'] = False
        run.last_error = 'artex: GET /api/report: 502'
        self.assertEqual(len(build(run).gate), 4)

    def test_cvss_orders_within_severity(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        f2 = make_finding(run, '2', 'high', 'confirmed', 1, True)
        f2.cvss_vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
        f2.cwe = ['CWE-564']
        f2.save()
        s = build(run)
        self.assertEqual([v['id'] for v in s['findings']], ['2', '1'])
        self.assertEqual(s['findings'][0]['cvss_score'], '9.8')
        self.assertEqual(s['findings'][0]['class_source'], 'triage+suggested')
        self.assertEqual(s['findings'][0]['owasp'], ['A03:2021'])

    def test_baseline_comparison(self):
        run = make_run()
        base = make_run(key='0000000000000001', state=Run.State.REPORTED)
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        make_finding(run, '2', 'low', 'confirmed', 1, True)
        prev = make_finding(base, '9', 'high', 'confirmed', 1, True)
        prev.fingerprint = 'fp-1'
        prev.save()
        make_finding(base, '8', 'medium', 'confirmed', 1, True)
        c = build(run, base)['changes']
        self.assertEqual((len(c['new']), len(c['persisting']), len(c['resolved'])), (1, 1, 1))
        other = make_run(key='0000000000000002', state=Run.State.REPORTED, engagement='someone-else')
        with self.assertRaises(ReportError):
            build(run, other)

    def test_render_is_deterministic(self):
        tmpl = default_template()
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        a = build(run)
        run.state = Run.State.REPORTED
        b = build(run)
        ra, rb = render(a, tmpl), render(b, tmpl)
        self.assertEqual(ra, rb)
        self.assertEqual(report_id(a, tmpl), report_id(b, tmpl))
        self.assertTrue(report_id(a, tmpl).startswith('final-'))
        a.draft = True
        a.hash()
        self.assertTrue(report_id(a, tmpl).startswith('draft-'))

    def test_untrusted_text_is_inert(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='<script>alert(1)</script> [x](javascript:1)',
                     summary='```\n<img src=x onerror=alert(1)>\n```', report='## <b>Impact</b>\nbody')
        files = render(build(run), default_template())
        html, md = files['report.html'].decode(), files['report.md'].decode()
        self.assertNotIn('<script>', html)
        self.assertNotIn('<img', html)
        self.assertNotIn('<b>Impact', html)
        self.assertIn('&lt;script&gt;', html)
        self.assertIn('`<script>alert(1)</script> [x](javascript:1)`', md)
        self.assertIn('````text\n```\n<img src=x onerror=alert(1)>\n```\n````', md)
        self.assertTrue(md.startswith('# Security assessment report'))
        self.assertTrue(html.startswith('<!DOCTYPE html>'))


class PartsTests(TestCase):
    def test_parts_by_name(self):
        got = parts('## Overview\nA\n## Proof of Concept\n```\n## PoC not a heading\n```\n'
                    '## Remediation\nB\n## Remediation ##\nC\n## Vendor notes\nD\n')
        self.assertEqual(set(got), set(PARTS))
        self.assertEqual(got['overview'], 'A')
        self.assertIn('## PoC not a heading', got['poc'])
        self.assertEqual(got['remediation'], 'B\n\nC')
        self.assertEqual(got['impact'], '')

    def test_subheadings_stay_in_their_part(self):
        md = ('# Title\n## Evidence\n### Request\n```\nGET /\n```\n### Response\n```\n200\n```\n'
              + ''.join(f'### Note {i}\nn\n' for i in range(45)) + '## Remediation\nfix\n')
        got = parts(md)
        self.assertIn('### Request', got['evidence'])
        self.assertIn('GET /', got['evidence'])
        self.assertIn('### Note 44', got['evidence'])
        self.assertEqual(got['remediation'], 'fix')
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True,
                     report='## Reproduction steps\n### Step 1\nsend\n' + md)
        self.assertEqual(build(run).gate, [])

    def test_gate_needs_sections(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, report='## Overview\nonly this\n')
        make_finding(run, '2', 'low', 'confirmed', 1, True, report='')
        s = build(run)
        self.assertIn("finding 1: its report has no evidence, reproduction, remediation section; ARTEX's reporter "
                      'agent writes them', s.gate)
        self.assertIn('finding 2: ARTEX has not written its report yet; once its reporter agent has, sync the run', s.gate)
        with override_settings(REPORT_REQUIRED_SECTIONS=['remediation']):
            self.assertIn('finding 1: its report has no remediation section; ARTEX\'s reporter agent writes them',
                          build(run).gate)
        with override_settings(REPORT_REQUIRED_SECTIONS=[]):
            self.assertEqual(build(run).gate, [])
        with override_settings(REPORT_REQUIRED_SECTIONS=['nonsense']), self.assertRaises(ReportError):
            build(run)


class PublishTests(TempDataMixin, TestCase):
    def test_final_publish(self):
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        report, snap = publish(run, 'alice')
        self.assertEqual(report.kind, 'final')
        run.refresh_from_db()
        self.assertEqual(run.state, Run.State.REPORTED)
        directory = self.data_dir / 'reports' / run.key / report.report_id
        self.assertEqual(stat.S_IMODE(os.stat(directory).st_mode), 0o700)
        for name in ('report.md', 'report.html', 'report.json', 'manifest.json'):
            self.assertEqual(stat.S_IMODE(os.stat(directory / name).st_mode), 0o600, name)
        manifest = json.loads((directory / 'manifest.json').read_text())
        self.assertEqual(manifest['data_sha256'], snap.data_sha256)
        self.assertEqual(manifest['files'], report.files)
        self.assertEqual(manifest['generated_by'], 'alice')
        self.assertEqual([(e['action'], e['phase']) for e in read_tail()],
                         [('report.publish', 'ok'), ('report.publish', 'attempt')])
        again, _ = publish(run, 'alice')
        self.assertEqual(again.pk, report.pk)
        self.assertEqual(Report.objects.count(), 1)

    def test_gate_blocks_final_but_not_draft(self):
        run = make_run(state=Run.State.ACTIVE)
        make_finding(run, '1', 'high', 'confirmed', 1, False)
        with self.assertRaises(GateFailed) as cm:
            publish(run, 'alice')
        self.assertEqual(len(cm.exception.failures), 2)
        self.assertFalse(Report.objects.exists())
        report, _ = publish(run, 'alice', draft=True)
        self.assertEqual(report.kind, 'draft')
        self.assertEqual(len(report.gate_failures), 2)
        run.refresh_from_db()
        self.assertEqual(run.state, Run.State.ACTIVE)
        self.assertEqual(read_tail(), [])
        md = (self.data_dir / 'reports' / run.key / report.report_id / 'report.md').read_text()
        self.assertTrue(md.startswith('> **DRAFT: not for release.**'))

    def test_own_baseline_refused(self):
        run = make_run()
        with self.assertRaises(ReportError):
            publish(run, 'alice', baseline=run)

    def test_custom_template_dir(self):
        d = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (d / 'template.json').write_text('{"id": "short", "version": 2}')
        (d / 'report.md').write_text('# {{ run.engagement|code }}\n')
        (d / 'report.html').write_text('<h1>{{ run.engagement }}</h1>{% for f in findings %}{{ f.name }}{% endfor %}')
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='<i>x</i>')
        report, _ = publish(run, 'alice', template_dir=d)
        self.assertEqual(report.template, 'short@v2')
        html = (self.data_dir / 'reports' / run.key / report.report_id / 'report.html').read_text()
        self.assertEqual(html, '<h1>acme</h1>&lt;i&gt;x&lt;/i&gt;')
        (d / 'template.json').write_text('{"id": "Bad Id", "version": 1}')
        with self.assertRaises(ReportError):
            load_template(d)
        (d / 'template.json').write_text('{"id": "ok", "version": 1}')
        (d / 'report.html').write_text('{% include "/etc/passwd" %}')
        with self.assertRaises(ReportError):
            publish(run, 'alice', template_dir=d)


class DownloadTests(TempDataMixin, TestCase):
    def setUp(self):
        super().setUp()
        run = make_run()
        make_finding(run, '1', 'high', 'confirmed', 1, True)
        self.report, _ = publish(run, 'alice')
        self.user = User.objects.create_user('staff', is_staff=True)

    def url(self, name):
        return reverse('reports:download', args=[self.report.pk, name])

    def test_permission_required(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(self.url('report.md')).status_code, 403)
        self.user.is_staff = False
        self.user.save()
        self.assertEqual(self.client.get(self.url('report.md')).status_code, 403)
        self.client.logout()
        self.assertEqual(self.client.get(self.url('report.md')).status_code, 302)

    def test_download(self):
        self.user.user_permissions.add(Permission.objects.get(codename='view_run', content_type__app_label='runs'))
        self.client.force_login(self.user)
        r = self.client.get(self.url('report.html'))
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r['Content-Disposition'].startswith('attachment;'))
        self.assertIn('sandbox', r['Content-Security-Policy'])
        self.assertEqual(self.client.get(self.url('manifest.json')).status_code, 200)
        for bad in ('..', 'secret.txt', 'report.MD'):
            self.assertEqual(self.client.get(self.url(bad)).status_code, 404, bad)
        path = self.data_dir / 'reports' / self.report.run.key / self.report.report_id / 'report.md'
        path.write_text('tampered')
        self.assertEqual(self.client.get(self.url('report.md')).status_code, 404)


    def test_print_view(self):
        url = reverse('reports:print', args=[self.report.pk])
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(url).status_code, 403)
        self.user.user_permissions.add(Permission.objects.get(codename='view_run', content_type__app_label='runs'))
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200)
        self.assertNotIn('Content-Disposition', r)
        self.assertIn('sandbox', r['Content-Security-Policy'])
        self.assertIn("form-action 'none'", r['Content-Security-Policy'])
        self.assertIn(b'Security assessment report', r.content)
        self.assertContains(self.client.get(reverse('reports:detail', args=[self.report.pk])), url)
        path = self.data_dir / 'reports' / self.report.run.key / self.report.report_id / 'report.html'
        path.write_text('tampered')
        self.assertEqual(self.client.get(url).status_code, 404)


class StrictTemplateTests(TestCase):
    def snapshot(self, **kw):
        run = make_run(**kw)
        return run, build(run)

    def tpl(self, md='x', html='x'):
        from .render import ReportTemplate
        return ReportTemplate('t', 1, md, html)

    def test_unknown_variable_is_an_error(self):
        _, snap = self.snapshot()
        for t in (self.tpl(md='{{ run.engagment }}'), self.tpl(html='{{ findngs|length }}')):
            with self.assertRaisesMessage(ReportError, 'does not have'):
                render(snap, t)
        render(snap, self.tpl(md='{% if nothing %}{{ nothing }}{% endif %}{% for f in nothing %}{% endfor %}'))

    def test_html_cannot_opt_out_of_escaping(self):
        run, _ = self.snapshot()
        make_finding(run, '1', 'high', 'confirmed', 1, True, name='<script>x</script>')
        snap = build(run)
        for html in ('{% for f in findings %}{{ f.name|safe }}{% endfor %}',
                     '{{ findings|safeseq }}'):
            with self.subTest(html=html), self.assertRaisesMessage(ReportError, 'may not use'):
                render(snap, self.tpl(html=html))
        with self.assertRaisesMessage(ReportError, 'may not use'):
            self.tpl(html='{% autoescape off %}{{ run }}{% endautoescape %}')

    def test_default_template_renders_every_shape(self):
        run, snap = self.snapshot()
        render(snap, default_template())
        base = make_run(key='0123456789abcdef')
        make_finding(base, '1', 'high', 'confirmed', 1, True)
        make_finding(run, '2', 'low', 'unconfirmed', 0, False, cvss_vector='')
        run.state = Run.State.ACTIVE
        run.live = {}
        run.save()
        snap = build(run, baseline=base)
        snap.draft = True
        render(snap, default_template())
