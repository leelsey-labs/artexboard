# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import json
import os
import tempfile
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from .log import AuditError, Log, OutcomeNotLogged, TornLine, read_tail, verify


class AuditLogTests(SimpleTestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / 'audit.jsonl'

    def tearDown(self):
        self.dir.cleanup()

    def entries(self):
        return [json.loads(x) for x in self.path.read_text().splitlines()]

    def test_do_records_attempt_and_outcome(self):
        log = Log('alice', self.path)
        self.assertEqual(log.do('task.pause', '42', {'why': 'test'}, lambda: 'done'), 'done')
        with self.assertRaises(RuntimeError):
            log.do('task.resume', '42', None, lambda: (_ for _ in ()).throw(RuntimeError('boom')))
        e = self.entries()
        self.assertEqual([x['phase'] for x in e], ['attempt', 'ok', 'attempt', 'error'])
        self.assertEqual(e[0]['detail'], {'why': 'test'})
        self.assertEqual(e[3]['error'], 'boom')
        self.assertTrue(all(x['actor'] == 'alice' for x in e))
        self.assertEqual(verify(self.path).entries, 4)

    def test_tail_reads_back_only_as_far_as_it_needs(self):
        log = Log('alice', self.path)
        for i in range(40):
            log.write('task.pause', str(i), 'ok')
        reads = []
        real = os.pread

        def pread(fd, n, at):
            reads.append(n)
            return real(fd, n, at)
        with mock.patch('audit.log.TAIL_CHUNK', 300), mock.patch('audit.log.os.pread', side_effect=pread):
            self.assertEqual([e['target'] for e in read_tail(3, self.path)], ['39', '38', '37'])
            self.assertLess(sum(reads), self.path.stat().st_size // 2)
            self.assertEqual([e['target'] for e in read_tail(100, self.path)], [str(i) for i in range(39, -1, -1)])
        self.assertEqual(read_tail(5, Path(self.dir.name) / 'none.jsonl'), [])

    def test_do_refuses_when_log_is_unwritable(self):
        log = Log('alice', self.path)
        ran = []
        self.path.chmod(0o400)
        try:
            with self.assertRaises(AuditError):
                log.do('task.pause', '42', None, lambda: ran.append(1))
        finally:
            self.path.chmod(0o600)
        self.assertEqual(ran, [])

    def test_short_write_is_undone_and_refused(self):
        log = Log('alice', self.path)
        log.write('auth.login', 'alice', 'ok')
        before = self.path.read_bytes()
        ran = []
        real = os.write
        with mock.patch('audit.log.os.write', side_effect=lambda fd, data: real(fd, data[:10])):
            with self.assertRaises(AuditError):
                log.do('task.pause', '42', None, lambda: ran.append(1))
        self.assertEqual(ran, [])
        self.assertEqual(self.path.read_bytes(), before)
        log.write('task.pause', '42', 'attempt')
        self.assertEqual(verify(self.path).entries, 2)

    def test_unlogged_success_is_reported(self):
        log = Log('alice', self.path)

        def act():
            self.path.chmod(0o400)

        try:
            with self.assertRaises(OutcomeNotLogged):
                log.do('task.pause', '42', None, act)
        finally:
            self.path.chmod(0o600)

    def test_chain_detects_tampering(self):
        log = Log('alice', self.path)
        for i in range(3):
            log.write('x', str(i), 'ok')
        lines = self.path.read_text().splitlines()
        lines[1] = lines[1].replace('"target":"1"', '"target":"9"')
        self.path.write_text('\n'.join(lines) + '\n')
        with self.assertRaisesRegex(AuditError, 'line 3'):
            verify(self.path)
        self.path.write_text('\n'.join([lines[0], lines[2]]) + '\n')
        with self.assertRaisesRegex(AuditError, 'removed or reordered'):
            verify(self.path)

    def test_torn_tail_refuses_writes(self):
        Log('alice', self.path).write('x', '1', 'ok')
        with self.path.open('a') as f:
            f.write('{"seq":2')
        with self.assertRaises(TornLine):
            Log('alice', self.path)
