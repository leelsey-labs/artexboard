# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from artex.client import OPERATOR_PREFIX, InvalidID
from runs.models import Finding, Question, Run
from runs.services import (
    InvalidInput, ServiceError, answer, decide, extend, list_approvals, pause, resume, stop, sync, triage,
)

from .base import ACTOR, FakeArtexTestCase

PAUSED = {'kind': 'result', 'summary': '(paused for operator input: handoff; waiting for operator reply)'}


class ControlTests(FakeArtexTestCase):
    def test_pause_and_resume(self):
        self.assertTrue(pause(ACTOR, '42')['paused'])
        self.assertFalse(resume(ACTOR, '42')['paused'])
        with self.assertRaises(InvalidID):
            pause(ACTOR, '007')
        self.assertIn('"action":"task.pause"', self.audit_text())

    def test_stop_waives_only_open_goals(self):
        with self.assertRaises(InvalidInput):
            stop(ACTOR, '42', '  ')
        self.fake.set_task(paused=True)
        with self.assertRaisesMessage(ServiceError, 'is paused'):
            stop(ACTOR, '42', 'window closed')
        self.fake.set_task(paused=False, status='done')
        with self.assertRaisesMessage(ServiceError, 'already ended'):
            stop(ACTOR, '42', 'window closed')
        self.fake.set_task(status='running')
        self.assertEqual(stop(ACTOR, '42', 'window closed'), 2)
        patched = [r.path for r in self.fake.requests() if r.method == 'PATCH']
        self.assertEqual(patched, ['/api/tasks/42/goals/7', '/api/tasks/42/goals/9'])
        self.assertEqual(stop(ACTOR, '42', 'again'), 0)

    def test_stop_paused_task_with_resume(self):
        self.fake.set_task(paused=True)
        self.assertEqual(stop(ACTOR, '42', 'window closed', resume=True), 2)

    def test_approvals_and_decide_audit(self):
        [p] = list_approvals('42')
        self.assertEqual(p['id'], 5)
        self.assertEqual(list_approvals('43'), [])
        d = decide(ACTOR, 5, 'allow')
        self.assertEqual((d.task_id, d.tool), ('42', 'Bash'))
        text = self.audit_text()
        for want in ('"tool":"Bash"', '"task_id":"42"', f'"input_sha256":"{d.input_sha256}"'):
            self.assertIn(want, text)
        self.assertEqual(self.fake.decided(), {5})
        with self.assertRaisesMessage(ServiceError, 'not pending'):
            decide(ACTOR, '6', 'deny')
        self.assertFalse(any('pending/6/decide' in p for p in self.fake.paths()))
        with self.assertRaises(InvalidInput):
            decide(ACTOR, '5', 'maybe')

    def test_decide_conflict(self):
        self.fake.overrides['POST /api/intercept/pending/5/decide'] = lambda r: (409, {'error': 'already decided'})
        with self.assertRaisesMessage(ServiceError, 'already decided elsewhere'):
            decide(ACTOR, 5, 'deny')

    def test_extend(self):
        self.assertEqual(extend(ACTOR, '42', 600)['added_seconds'], 600)
        for bad in (0, 4000, 'x', True):
            with self.subTest(seconds=bad), self.assertRaises(InvalidInput):
                extend(ACTOR, '42', bad)
        self.fake.overrides['POST /api/tasks/42/extend'] = lambda r: (409, {'error': 'no timeout'})
        with self.assertRaisesMessage(ServiceError, 'cannot be extended'):
            extend(ACTOR, '42', '60')


class FlowTests(FakeArtexTestCase):
    def seed_findings(self):
        self.fake.set_findings(
            {'id': 'n1', 'finding_id': '101', 'name': 'SQL injection in /search', 'vulnclass': 'SQL Injection',
             'severity': 'high', 'status': 'confirmed', 'summary': 'Boolean-based SQLi on q.\x1b[31m',
             'report': '## Description\nx\n', 'evidence_version': 2,
             'assets': [{'id': 'a1', 'type': 'endpoint', 'label': 'GET /search'}]},
            {'id': 'n2', 'finding_id': '102', 'name': 'Verbose error', 'vulnclass': 'information disclosure',
             'severity': 'low', 'status': 'false_positive', 'evidence_version': 1},
        )
        self.fake.set_retests('101', {'id': 1, 'status': 'done', 'verdict': 'reproduced'})

    def test_sync_questions_answer_triage(self):
        run = self.start()
        self.seed_findings()
        self.fake.add_activity({'intent_id': '77', 'kind': 'user', 'worker': 'worker',
                                'summary': OPERATOR_PREFIX + ' enter the OTP sent to qa@example.test'},
                               {'intent_id': '77', **PAUSED})
        res = sync(run.key)
        self.assertEqual((res.new_findings, res.new_questions), (2, 1))
        run.refresh_from_db()
        self.assertEqual(run.live['open_questions'], 1)
        self.assertEqual(Finding.objects.get(run=run, finding_id='101').retests[0]['verdict'], 'reproduced')

        with self.assertRaises(InvalidInput):
            answer(ACTOR, run.key, '77', '   ')
        self.fake.set_intent('77', 'running')
        with self.assertRaisesMessage(ServiceError, 'not waiting'):
            answer(ACTOR, run.key, '77', 'too early')
        self.assertEqual(self.fake.messages(), [])
        self.fake.set_intent('77', 'paused')
        q = answer(ACTOR, run.key, '77', 'The code is 123456')
        self.assertEqual(self.fake.messages(), ['77:The code is 123456'])
        self.assertEqual((q.answered, q.answered_by, q.request_id, q.answer),
                         (True, ACTOR, f'board-{run.key}-{q.seq}', ''))
        with self.assertRaisesMessage(ServiceError, 'no open question'):
            answer(ACTOR, run.key, '77', 'again')

        # Answered in the ARTEX UI, then asked again: the stale question must not take the new one's answer.
        self.fake.add_activity({'intent_id': '78', 'kind': 'user', 'worker': 'worker',
                                'summary': OPERATOR_PREFIX + ' first?'}, {'intent_id': '78', **PAUSED})
        self.fake.set_intent('78', 'paused')
        sync(run.key)
        first = Question.objects.get(run=run, intent_id='78')
        self.fake.add_activity({'intent_id': '78', 'kind': 'user', 'worker': 'user', 'summary': 'answered in UI'},
                               {'intent_id': '78', 'kind': 'user', 'worker': 'worker',
                                'summary': OPERATOR_PREFIX + ' second?'})
        with self.assertRaisesMessage(ServiceError, 'asked again'):
            answer(ACTOR, run.key, '78', 'meant for the first')
        self.assertEqual(len(self.fake.messages()), 1)
        sync(run.key)
        # The page still shows the first question: its answer must not reach the second.
        with self.assertRaisesMessage(ServiceError, 'newer question'):
            answer(ACTOR, run.key, '78', 'meant for the first', seq=first.seq)
        self.assertEqual(len(self.fake.messages()), 1)
        answer(ACTOR, run.task_id, '78', 'for the second')
        self.assertEqual(len(self.fake.messages()), 2)
        self.assertEqual(Question.objects.filter(run=run, answered=True).count(), 2)

        audit = self.audit_text()
        self.assertNotIn('123456', audit)
        self.assertIn('"message_sha256"', audit)

        f = triage(ACTOR, run.key, '101', cvss='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', cwe=['CWE-89'],
                   note='Confirmed by hand.')
        self.assertEqual((f.cvss_score, f.cwe, f.triaged_by), (9.8, ['CWE-89'], ACTOR))
        triage(ACTOR, run.key, '102', exclude=True)
        self.assertTrue(Finding.objects.get(run=run, finding_id='102').exclude)
        with self.assertRaises(InvalidInput):
            triage(ACTOR, run.key, '101', cvss='AV:N/garbage')
        with self.assertRaises(InvalidInput):
            triage(ACTOR, run.key, '101', cwe=['89'])
        with self.assertRaises(InvalidInput):
            triage(ACTOR, run.key, '101')
        with self.assertRaises(ServiceError):
            triage(ACTOR, run.key, '999', note='x')
        self.assertIn('"action":"finding.triage"', self.audit_text())

        self.fake.set_task(status='done')
        self.assertTrue(sync(run.key).final)
        run.refresh_from_db()
        self.assertEqual(run.state, Run.State.INGESTED)

    def test_answer_refused_by_artex(self):
        run = self.start()
        self.fake.add_activity({'intent_id': '77', 'kind': 'user', 'summary': OPERATOR_PREFIX + ' x?'},
                               {'intent_id': '77', **PAUSED})
        sync(run.key)
        self.fake.set_intent('77', 'paused')
        self.fake.set_task(paused=True)
        with self.assertRaisesMessage(ServiceError, 'ARTEX refused the answer'):
            answer(ACTOR, run.key, '77', 'hello')
        self.assertFalse(Question.objects.get(run=run).answered)
