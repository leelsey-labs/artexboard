# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import os
import stat
from datetime import UTC, datetime
from unittest import mock

from django.db import connection
from django.test import SimpleTestCase
from django.test.utils import CaptureQueriesContext

from artex.client import OPERATOR_PREFIX
from artex.fake import evidence_bytes
from runs.models import EvidencePackage, Finding, Question, Run
from runs.services import SyncError, evidence_path, guard_warning, sync, sync_runs, verify
from runs.services import ingest
from runs.services.ingest import (end_reason, fingerprint, guard_text, hash_finding, live_view, merge_questions,
                                  open_questions)

from .base import KEY, FakeArtexTestCase

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


def now():
    return NOW


class SyncTests(FakeArtexTestCase):
    def setUp(self):
        super().setUp()
        self.run = self.active_run()

    def finding_paths(self, since):
        return [r.path for r in self.fake.requests()[since:]
                if r.path in ('/api/exploration/findings/101', '/api/exploration/findings/export')]

    def test_tracks_revisions_and_evidence(self):
        f = {'finding_id': '101', 'name': 'SQLi', 'vulnclass': 'sql injection', 'severity': 'high',
             'status': 'confirmed', 'evidence_version': 1, 'report': '## A\nfirst\n'}
        self.fake.set_findings(f)
        res = sync(KEY, now=now)
        self.assertEqual((res.new_findings, res.evidence_fetched), (1, 1))
        before = len(self.fake.requests())
        res = sync(KEY, now=now)
        self.assertEqual(res.new_findings + res.changed_findings + res.evidence_fetched, 0)
        self.assertEqual(self.finding_paths(before), [], 'refetched without a change')
        self.fake.set_findings({**f, 'severity': 'critical', 'evidence_version': 2, 'report': '## A\nsecond\n'})
        res = sync(KEY, now=now)
        self.assertEqual((res.changed_findings, res.evidence_fetched), (1, 1))
        sf = Finding.objects.get(run=self.run, finding_id='101')
        self.assertEqual(sf.revisions.count(), 2)
        self.assertEqual(sf.data['report'], '## A\nsecond\n')
        self.assertEqual(sf.evidence.count(), 2)
        ev = sf.latest_evidence()
        self.assertEqual((ev.evidence_version, ev.verify), (2, EvidencePackage.Verify.NOT_RUN))
        path = evidence_path(ev.sha256)
        self.assertEqual(path.read_bytes(), evidence_bytes('101', 2))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(sf.revisions.last().hash, hash_finding(sf.data))

    def test_a_sync_alongside_does_not_store_evidence_twice(self):
        self.fake.set_findings({'finding_id': '101', 'name': 'SQLi', 'severity': 'high', 'evidence_version': 1})
        real = ingest.fetch_evidence

        def alongside(*args, **kwargs):
            # Another sync of the same run finishes while this one downloads.
            with mock.patch.object(ingest, 'fetch_evidence', real):
                sync(KEY, now=now)
            return real(*args, **kwargs)

        with mock.patch.object(ingest, 'fetch_evidence', alongside):
            sync(KEY, now=now)
        self.assertEqual(EvidencePackage.objects.count(), 1)

    def test_an_unchanged_sync_does_not_query_per_finding(self):
        def queries(n):
            Finding.objects.all().delete()
            self.fake.set_findings(*({'finding_id': str(100 + i), 'name': 'x', 'severity': 'low',
                                      'evidence_version': 1} for i in range(n)))
            sync(KEY, now=now)
            with CaptureQueriesContext(connection) as ctx:
                sync(KEY, now=now)
            return len(ctx)

        self.assertEqual(queries(1), queries(6))

    def test_equal_findings_hash_equally(self):
        a = {'finding_id': '1', 'name': 'x', 'severity': 'low'}
        b = {'severity': 'low', 'unknown_new_field': 3, 'name': 'x', 'finding_id': '1'}
        self.assertEqual(hash_finding(a), hash_finding(b))
        self.assertNotEqual(hash_finding(a), hash_finding({**a, 'severity': 'high'}))

    def test_broken_verifier_keeps_the_package(self):
        self.configure(EVIDENCE_VERIFIER=str(self.tmp / 'missing-verifier'))
        self.fake.set_findings({'finding_id': '101', 'name': 'SQLi', 'severity': 'high', 'evidence_version': 1})
        self.fake.set_task(status='done')
        with self.assertRaises(SyncError) as cm:
            sync(KEY, now=now)
        self.assertFalse(cm.exception.result.final)
        ev = Finding.objects.get(run=self.run, finding_id='101').latest_evidence()
        self.assertEqual((ev.verify, ev.verify_note), (EvidencePackage.Verify.NOT_RUN, 'verifier could not run'))
        with self.assertRaises(SyncError):
            sync(KEY, now=now)  # still unverified, so the run is not final
        script = self.tmp / 'verify.sh'
        script.write_text("#!/bin/sh\nprintf '%s' '{\"outcome\":\"pass\"}'\n")
        script.chmod(0o700)
        self.configure(EVIDENCE_VERIFIER=str(script))
        before = len(self.fake.requests())
        self.assertTrue(sync(KEY, now=now).final)
        self.assertNotIn('/api/exploration/findings/export', [r.path for r in self.fake.requests()[before:]])
        ev.refresh_from_db()
        self.assertEqual(ev.verify, EvidencePackage.Verify.PASS)

    def test_verifier_outcomes(self):
        script = self.tmp / 'verify.sh'
        path = self.tmp / 'x.zip'
        path.write_bytes(b'zip')
        for body, code, want in (('{"outcome":"pass"}', 0, ('pass', '')),
                                 ('{"outcome":"no-bound-traffic"}', 0, ('no-bound-traffic', '')),
                                 ('{"outcome":"fail","failures":[1,2]}', 1, ('fail', 'fail; 2 failed check(s)'))):
            script.write_text(f"#!/bin/sh\nprintf '%s' '{body}'\nexit {code}\n")
            script.chmod(0o700)
            self.assertEqual(verify(str(script), path, '0' * 64), want)
        script.write_text('#!/bin/sh\nexit 3\n')
        with self.assertRaises(Exception):
            verify(str(script), path, '0' * 64)
        with self.assertRaises(Exception):
            verify('relative/verifier', path, '0' * 64)

    def test_finalises_terminal_task(self):
        self.fake.set_task(status='done')
        res = sync(KEY, now=now)
        self.assertTrue(res.final)
        run = Run.objects.get(key=KEY)
        self.assertEqual((run.state, run.live['state']), (Run.State.INGESTED, 'finished'))
        self.assertIsNotNone(run.outcome)
        self.assertIsNotNone(run.finished_at)
        self.assertIn('ARTEX report', run.artex_report)
        n = len(self.fake.requests())
        sync(KEY, now=now)
        self.assertEqual(len(self.fake.requests()), n, 'ingested run synced again without refresh')
        sync(KEY, now=now, refresh=True)
        self.assertGreater(len(self.fake.requests()), n)
        # A goal edit in ARTEX revives the task: the run is live again.
        self.fake.set_task(status='running')
        self.assertFalse(sync(KEY, now=now, refresh=True).final)
        run.refresh_from_db()
        self.assertEqual((run.state, run.finished_at, run.ingested_at), (Run.State.ACTIVE, None, None))

    def test_guards_flagged_during_sync(self):
        safe = {'turbo': False, 'target_gate': True}
        cases = [({'turbo': True}, 'turbo is on'), ({'target_gate': False}, 'the target gate is off')]
        for changes, issue in cases:
            self.fake.set_task(**{**safe, **changes})
            with self.subTest(changes=changes):
                self.assertFalse(sync(KEY, now=now).guards_ok)
                run = Run.objects.get(key=KEY)
                self.assertFalse(run.live['guards_ok'])
                self.assertEqual(run.live['guard_issues'], [issue])
                self.assertEqual(guard_warning(run), f'run {KEY}: task {run.task_id} in ARTEX: {issue}')
                [(_, res, errors)] = sync_runs(now=now)
                self.assertIsNotNone(res)
                self.assertTrue(any(issue in e for e in errors))
        self.fake.set_task(**safe)
        self.assertTrue(sync(KEY, now=now).guards_ok)
        self.assertEqual(guard_warning(Run.objects.get(key=KEY)), '')

    def test_questions_are_stored(self):
        self.fake.add_activity({'intent_id': '77', 'kind': 'user', 'summary': OPERATOR_PREFIX + ' OTP?'},
                               {'intent_id': '77', 'kind': 'result', 'summary': '(paused for operator input: x)'})
        res = sync(KEY, now=now)
        self.assertEqual(res.new_questions, 1)
        q = Question.objects.get(run=self.run)
        self.assertTrue(q.paused)
        run = Run.objects.get(key=KEY)
        self.assertEqual((run.activity_cursor, run.live['open_questions'], run.live['state']),
                         (2, 1, 'awaiting_operator'))
        self.assertEqual(sync(KEY, now=now).new_questions, 0)


class PureTests(SimpleTestCase):
    def test_questions_close(self):
        q = {'seq': 1, 'intent_id': '7', 'kind': 'user', 'summary': OPERATOR_PREFIX + ' code?'}
        tool = {'seq': 2, 'intent_id': '7', 'kind': 'tool_result', 'summary': 'finishing step'}
        pause = {'seq': 3, 'intent_id': '7', 'kind': 'result',
                 'summary': '(paused for operator input: handoff; waiting for operator reply)'}
        other = {'seq': 4, 'intent_id': '8', 'kind': 'text', 'summary': 'another intent'}

        qs = []
        self.assertEqual(merge_questions(qs, [q, tool, pause, other]), 1)
        self.assertEqual(open_questions(qs), 1)
        self.assertEqual(merge_questions(qs, [q]), 0)
        merge_questions(qs, [{'seq': 5, 'intent_id': '7', 'kind': 'user', 'summary': '123456'}])
        self.assertEqual(open_questions(qs), 0)
        self.assertTrue(qs[0].resumed)

        qs = []
        merge_questions(qs, [q, tool, pause])
        merge_questions(qs, [{'seq': 6, 'intent_id': '7', 'kind': 'tool_use', 'summary': 'resumed'}])
        self.assertEqual(open_questions(qs), 0, 'resume without a reply not seen')

        qs = []
        newer = {'seq': 7, 'intent_id': '7', 'kind': 'user', 'summary': OPERATOR_PREFIX + ' again?'}
        merge_questions(qs, [q, pause, newer])
        self.assertEqual(open_questions(qs), 1)
        self.assertTrue(qs[0].resumed)
        self.assertFalse(qs[1].resumed)

    def test_live_state(self):
        t = datetime.fromtimestamp(10_000, UTC)
        cases = [
            ({'status': 'done'}, 0, 'finished'),
            ({'status': 'running', 'paused': True}, 1, 'paused'),
            ({'status': 'running'}, 2, 'awaiting_approval'),
            ({'status': 'running', 'last_activity_unix': 10_000 - 3600}, 0, 'stalled'),
            ({'status': 'running', 'planning': {'state': 'needs_attention'}}, 0, 'stalled'),
            ({'status': 'queued'}, 0, 'queued'),
            ({'status': 'running', 'last_activity_unix': 10_000 - 60, 'target_gate': True}, 0, 'running'),
        ]
        for task, pending, want in cases:
            self.assertEqual(live_view(task, 0, pending, t)['state'], want, task)
        self.assertEqual(live_view({'status': 'running'}, 1, 1, t)['state'], 'awaiting_operator')
        self.assertFalse(live_view({'status': 'running', 'turbo': True, 'target_gate': True}, 0, 0, t)['guards_ok'])
        safe = {'status': 'running', 'turbo': False, 'target_gate': True}
        self.assertTrue(live_view(safe, 0, 0, t)['guards_ok'])
        self.assertEqual(live_view({'status': 'running', 'target_gate': True}, 0, 0, t)['guard_issues'],
                         ['turbo is on'])
        self.assertEqual(live_view({**safe, 'turbo': True, 'target_gate': None}, 0, 0, t)['guard_issues'],
                         ['turbo is on', 'the target gate is off'])
        self.assertEqual(guard_text({'guards_ok': False}), 'turbo is on or the target gate is off')
        self.assertEqual(guard_text({'guard_issues': ['a', 7, 'b']}), 'a; b')

    def test_end_reason_and_fingerprint(self):
        waived = [{'state': 'abandoned', 'waived_by_operator': True}, {'state': 'met'}]
        self.assertEqual(end_reason({'status': 'done'}, waived), 'stopped')
        self.assertEqual(end_reason({'status': 'done'}, [{'state': 'met'}]), 'goals_met')
        self.assertEqual(end_reason({'status': 'done'}, []), 'done')
        self.assertEqual(end_reason({'status': 'timeout'}, []), 'timeout')
        a = {'vulnclass': 'SQL  Injection', 'assets': [{'type': 'endpoint', 'label': 'GET /b'},
                                                       {'type': 'endpoint', 'label': 'GET /a'}]}
        b = {'vulnclass': 'sql injection', 'name': 'other',
             'assets': [{'type': 'endpoint', 'label': 'GET /a'}, {'type': 'endpoint', 'label': 'GET /b'}]}
        self.assertEqual(fingerprint(a), fingerprint(b))
        self.assertNotEqual(fingerprint(a), fingerprint({**a, 'vulnclass': 'xss'}))
        self.assertNotEqual(fingerprint({'name': 'a'}), fingerprint({'name': 'b'}))
        self.assertIsInstance(Question(seq=1, intent_id='1'), Question)
