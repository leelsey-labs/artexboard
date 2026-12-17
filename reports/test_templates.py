# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.contrib.auth.models import Permission, User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from audit.log import read_tail

from .render import available, chosen
from .tests import TempDataMixin, make_finding, make_run

MD = '# {{ run.engagement|code }}\n'
HTML = '<h1>{{ run.engagement }}</h1>{% for f in findings %}<p>{{ f.name }}</p>{% endfor %}'


class TemplatePagesTests(TempDataMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.user = User.objects.create_user('pub', is_staff=True)
        self.run = make_run()
        make_finding(self.run, '1', 'high', 'confirmed', 1, True, name='<b>x</b>')
        self.client.force_login(self.user)

    def grant(self, *codenames):
        for c in codenames:
            self.user.user_permissions.add(Permission.objects.get(codename=c, content_type__app_label='runs'))

    def post(self, url, **data):
        return self.client.post(url, {'version': 1, 'md': MD, 'html': HTML, **data})

    def test_permission(self):
        for url in (reverse('reports:templates'), reverse('reports:template_new')):
            self.assertEqual(self.client.get(url).status_code, 403)

    def test_publishing_needs_the_right_to_read_runs(self):
        self.grant('publish_report')
        r = self.client.post(reverse('runs:publish', args=[self.run.pk]), {'draft': 'on'})
        self.assertEqual(r.status_code, 403)

    def test_create_edit_delete(self):
        self.grant('publish_report')
        new = reverse('reports:template_new')
        r = self.client.get(new)
        self.assertContains(r, 'Security assessment report')  # starts as a copy of the built-in template
        self.assertEqual(self.post(new, id='Bad Id').status_code, 400)
        self.assertEqual(self.post(new, id='board-default').status_code, 400)
        self.assertEqual(self.post(new, id='new').status_code, 400)
        self.assertFalse((self.data_dir / 'report_templates' / 'board-default').exists())
        self.assertRedirects(self.post(new, id='short'), reverse('reports:templates'))
        self.assertEqual(chosen('short').name, 'short@v1')
        self.assertIn(('short', 'short@v1'), available())
        self.assertEqual(self.post(new, id='short').status_code, 400)  # already exists
        edit = reverse('reports:template_edit', args=['short'])
        self.assertContains(self.client.get(edit), 'run.engagement')
        self.post(edit, id='other', version=2)
        self.assertEqual(chosen('short').name, 'short@v2')
        r = self.post(edit, version=2, html='<p>changed</p>')
        self.assertIn('needs a higher version', str(r.context['form'].non_field_errors()))
        self.post(edit, version=3, html='<p>changed</p>')
        self.assertEqual(chosen('short').name, 'short@v3')
        self.post(edit, version=4)
        self.assertFalse((self.data_dir / 'report_templates' / 'other').exists())
        self.assertContains(self.client.get(reverse('reports:templates')), 'short@v4')
        self.client.post(reverse('reports:template_delete', args=['short']))
        self.assertFalse((self.data_dir / 'report_templates' / 'short').exists())
        self.assertEqual([(e['action'], e['phase']) for e in read_tail()][:2],
                         [('report.template.delete', 'ok'), ('report.template.delete', 'attempt')])
        self.assertEqual(len([e for e in read_tail() if e['action'] == 'report.template.save']), 8)

    def test_refuses_unsafe_or_broken(self):
        self.grant('publish_report')
        new = reverse('reports:template_new')
        # Without view_run a template is only compiled, so a render error cannot quote run data.
        r = self.post(new, id='leak', action='check', html='{{ findings.0.name|divisibleby:0 }}')
        self.assertContains(r, 'Both templates compile.')
        self.grant('view_run')
        for html in ('{% include "/etc/passwd" %}', '{% extends "base.html" %}', '{% autoescape off %}{% endautoescape %}',
                     '{% load static %}', '{% if %}', '{{ run.key|safe }}', '{{ nothing_here }}',
                     '{% url findings.0.name %}', '{% debug %}', '{% csrf_token %}',
                     '{{ counts.critical|divisibleby:0 }}', '{% for a, b in findings %}{% endfor %}'):
            r = self.post(new, id='bad', html=html)
            self.assertEqual(r.status_code, 400, html)
            self.assertTrue(r.context['form'].non_field_errors(), html)
        self.assertFalse((self.data_dir / 'report_templates' / 'bad').exists())
        self.assertEqual(read_tail(), [])
        r = self.post(new, id='ok', action='check')
        self.assertContains(r, 'Both templates compile and render with the newest run.')
        self.assertFalse((self.data_dir / 'report_templates' / 'ok').exists())

    def test_failed_save_keeps_the_old_template(self):
        from unittest import mock
        from . import library
        library.save('alice', 'tpl', 1, MD, HTML, new=True)
        real = library.write_atomic

        def failing(path, data):
            if path.name == 'report.md':
                raise OSError(28, 'No space left on device')
            return real(path, data)
        with mock.patch.object(library, 'write_atomic', failing), self.assertRaises(OSError):
            library.save('alice', 'tpl', 7, '# new\n', '<p>new</p>', new=False)
        self.assertEqual(chosen('tpl').name, 'tpl@v1')
        self.assertEqual((self.data_dir / 'report_templates' / 'tpl' / 'report.html').read_text(), HTML)
        self.assertEqual(sorted(p.name for p in (self.data_dir / 'report_templates').iterdir() if p.name not in ('.lock', '.versions.json')), ['tpl'])

    def test_upload(self):
        self.grant('publish_report')
        r = self.client.post(reverse('reports:template_new'), {
            'id': 'up', 'version': 3, 'md': '', 'html': 'ignored',
            'md_file': SimpleUploadedFile('report.md', MD.encode()),
            'html_file': SimpleUploadedFile('report.html', b'<p>{{ run.key }}</p>')})
        self.assertEqual(r.status_code, 302)
        self.assertEqual((self.data_dir / 'report_templates' / 'up' / 'report.html').read_text(),
                         '<p>{{ run.key }}</p>')
        r = self.client.post(reverse('reports:template_new'), {
            'id': 'up2', 'version': 1, 'md': MD, 'html_file': SimpleUploadedFile('report.html', b'\xff\xfe')})
        self.assertEqual(r.status_code, 400)

    def test_preview(self):
        self.grant('publish_report')
        new = reverse('reports:template_new')
        r = self.post(new, id='pv', action='preview', run=self.run.pk)
        self.assertEqual(r.status_code, 400)  # no runs to choose without view_run
        self.grant('view_run')
        r = self.post(new, id='pv', action='preview', run=self.run.pk)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.content, b'<h1>acme</h1><p>&lt;b&gt;x&lt;/b&gt;</p>')
        self.assertIn('sandbox', r['Content-Security-Policy'])
        r = self.post(new, id='pv', action='preview-md', run=self.run.pk)
        self.assertEqual(r['Content-Type'], 'text/plain; charset=utf-8')
        self.assertEqual(r.content, b'# `acme`\n')
        self.assertEqual(self.post(new, id='pv', action='preview').status_code, 400)
        r = self.post(new, id='pv', action='preview', run=self.run.pk, html='{{ nothing_here }}')
        self.assertIn('nothing_here', str(r.context['form'].non_field_errors()))
        r = self.post(new, id='pv', action='preview', run=self.run.pk, html='{{ run.key|safe }}')
        self.assertIn('|safe', str(r.context['form'].non_field_errors()))
        self.assertFalse((self.data_dir / 'report_templates' / 'pv').exists())
        self.assertEqual(read_tail(), [])
