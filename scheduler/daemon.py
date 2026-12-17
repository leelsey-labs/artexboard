# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The background loop: fire due schedule slots, finish interrupted scheduled submissions and sync active runs.
Writes happen only while the ARTEX version gate passes; syncs are read-only and always run."""

import datetime as dt
import smtplib
import time

from django.db import DatabaseError, connections
from django.utils import timezone

from artex.client import ArtexError, is_terminal
from artex.connection import current
from audit.log import AuditError
from engagements import enforce as windows
from runs.models import Run
from runs.services import ServiceError, guard_text, needs_submit, start_run, submit, sync, writer
from runs.services import budget
from runs.services.ingest import count_pending
from runs.services.limit import describe, enforce, limit_seconds, overdue
from runs.services.session import connect

from . import metrics, notify
from .models import Schedule
from .schedule import due, run_key

_TERMINAL = (Run.State.SUBMIT_FAILED, Run.State.INGESTED, Run.State.REPORTED)
_ENDED = (*_TERMINAL, Run.State.FINISHED)  # its ARTEX task has ended, even if its ingest has not
_FAILURES = (ArtexError, AuditError, ServiceError, OSError, ValueError)
# a locked database, a clash or a reply of the wrong shape fails one item, not the rest
_ITEM_FAILURES = (*_FAILURES, DatabaseError, TypeError, AttributeError, LookupError)


class Daemon:
    def __init__(self, *, actor, tick, sync_every, grace, out=None, client=None, now=timezone.now):
        if tick <= 0 or sync_every <= 0 or grace <= 0:
            raise ValueError('daemon: tick, sync interval and grace must be positive')
        self.actor, self.out, self.now = actor, out, now
        self.tick, self.sync_every, self.grace = tick, dt.timedelta(seconds=sync_every), dt.timedelta(seconds=grace)
        self._fixed, self._client, self._conf = client, None, None
        self._gate_was_ok, self._gate_error = None, None
        self._limit_warned = set()
        self._notify_error = ''

    def run(self, stop=lambda: False):
        while not stop():
            try:
                self.once()
            except Exception as exc:  # a database error must not end the loop: log it and try again next tick
                self._log(f'loop failed, retrying next tick: {type(exc).__name__}: {exc}')
                connections.close_all()
            time.sleep(self.tick)

    def once(self):
        now = self.now()
        try:
            self.client = self._connect()
        except _FAILURES as exc:
            self._gate_changed(False, exc)
            metrics.record_tick(False, now, exc)
            self._notify(now)
            return
        w = self._gate()
        if w is not None:
            self._step('schedules', self._fire_schedules, w, now)
            self._step('resuming submissions', self._resume_scheduled, w, now)
        self._step('syncing', self._sync_runs, now)
        self._step('time limits', self._enforce_limits, w, now)
        self._step('engagement windows', self._enforce_windows, w, now)
        self._step('token budgets', self._enforce_budgets, w, now)
        metrics.record_tick(w is not None, self.now(), self._gate_error)
        self._notify(now)

    def _step(self, name, fn, *args):
        try:
            fn(*args)
        except Exception as exc:  # one failing step must not skip the others, the tick record or the emails
            self._log(f'{name} failed, retrying next tick: {type(exc).__name__}: {exc}')

    def _connect(self):
        """The client for the connection in use, kept while it stays the same: it can change in the admin."""
        if self._fixed is not None:
            return connect(self._fixed)
        conf = current()
        if self._client is None or conf != self._conf:
            self._client, self._conf = connect(), conf
        return self._client

    def _gate(self):
        try:
            w, err = writer(self.actor, self.client), None
        except _FAILURES as exc:
            w, err = None, exc
        self._gate_changed(w is not None, err)
        self._gate_error = err
        return w

    def _gate_changed(self, ok, err):
        if self._gate_was_ok != ok:
            self._log('writes enabled: version gate passed' if ok else f'writes paused: {err}')
            self._gate_was_ok = ok

    def _fire_schedules(self, w, now):
        for s in Schedule.objects.filter(enabled=True).select_related('profile'):
            try:
                slot, fire = due(s, s.last_slot, now, self.grace)
            except ValueError as exc:
                self._log(f'schedule {s.slug}: {exc}')
                continue
            if slot is None or (s.last_slot and slot <= s.last_slot):
                continue
            key, stamp = run_key(s.slug, slot), slot.isoformat()
            skip = code = ''
            if not fire:
                skip, code = 'slot is older than the grace period', 'late'
            elif Run.objects.filter(schedule=s).exclude(key=key).exclude(state__in=_ENDED).exists():
                skip, code = 'the previous run of this schedule has not ended', 'overlap'
            if skip:
                self._log(f'schedule {s.slug} slot {stamp} skipped: {skip}')
            else:
                try:
                    start_run(self.actor, s.profile, s.base_url, s.hosts, s.root_domain, s.engagement,
                              run_key=key, schedule=s, session=w)
                    self._log(f'schedule {s.slug} slot {stamp}: run {key} submitted')
                except _ITEM_FAILURES as exc:
                    self._log(f'schedule {s.slug} slot {stamp}: run {key}: {exc}')
                    if not Run.objects.filter(key=key).exists():
                        code = 'failed'  # stopped before the run was recorded: nothing else would show it
            s.last_slot, s.last_skip = slot, code
            if skip:
                s.skipped += 1
            elif code != 'failed':
                s.last_run = key
            s.save(update_fields=['last_slot', 'last_run', 'skipped', 'last_skip'])

    def _resume_scheduled(self, w, now):
        for r in Run.objects.exclude(schedule=None).filter(state__in=(Run.State.SUBMITTING, Run.State.ACTIVE)):
            if now - r.updated_at < self.sync_every or not needs_submit(r):
                continue
            try:
                submit(self.actor, r.key, session=w)
            except _ITEM_FAILURES as exc:
                self._log(f'run {r.key}: resume: {exc}')

    def _sync_runs(self, now):
        """Sync each run once its interval has passed, and at once when the tool calls ARTEX holds for it changed,
        so a held call reaches the overview and the email within a tick."""
        runs = list(Run.objects.exclude(task_id='').filter(state__in=(Run.State.ACTIVE, Run.State.FINISHED))
                    .order_by('created_at'))
        revived = self._revived()
        runs += revived
        held = self._held() if runs else None
        for r in runs:
            changed = held is not None and count_pending(held, r.task_id) != r.live.get('pending_approvals', 0)
            if r not in revived and not changed and not self._sync_due(r, now):
                continue
            try:
                res = sync(r.key, client=self.client, refresh=r in revived)
            except _ITEM_FAILURES as exc:
                metrics.sync_failed()
                self._log(f'run {r.key}: sync: {exc}')
                continue
            r.refresh_from_db()
            self._report(r, res)

    def _revived(self):
        """Ingested runs whose task ARTEX reports live again (a goal edit or rerun), so they are synced back to
        active and the board's limit, questions and approvals cover them again."""
        try:
            live = {str(t.get('id')) for t in self.client.list_tasks()
                    if isinstance(t, dict) and isinstance(t.get('status'), str) and not is_terminal(t)}
        except _FAILURES:
            return []
        if not live:
            return []
        return list(Run.objects.filter(state__in=(Run.State.INGESTED, Run.State.REPORTED), task_id__in=live)
                    .order_by('created_at'))

    def _held(self):
        try:
            return self.client.list_pending()
        except _FAILURES:
            return None  # each run's own sync reports the failure

    def _sync_due(self, r, now):
        synced = r.live.get('synced_at')
        if not synced:
            return True
        try:
            return now - dt.datetime.fromisoformat(synced) >= self.sync_every
        except (TypeError, ValueError):
            return True

    def _enforce_limits(self, w, now):
        for r in Run.objects.filter(state=Run.State.ACTIVE, limit_paused_at=None, paused_since=None).exclude(
                running_since=None):
            if not overdue(r, now):
                continue
            if w is None:
                if r.pk not in self._limit_warned:
                    self._limit_warned.add(r.pk)
                    self._log(f'run {r.key} task {r.task_id}: past the board time limit, but writes are paused, so '
                              'the board cannot pause it')
                continue
            try:
                if enforce(w, r, now):
                    self._log(f'run {r.key} task {r.task_id}: paused, past the board time limit of '
                              f'{describe(limit_seconds(r))}')
            except _ITEM_FAILURES as exc:
                self._log(f'run {r.key}: time limit: {exc}')

    def _enforce_windows(self, w, now):
        for r, problem in windows.due(now):
            if w is None:
                if ('window', r.pk) not in self._limit_warned:
                    self._limit_warned.add(('window', r.pk))
                    self._log(f'run {r.key} task {r.task_id}: {problem}, but writes are paused, so the board cannot '
                              'pause it')
                continue
            try:
                if windows.enforce(w, r, problem, now):
                    self._log(f'run {r.key} task {r.task_id}: paused, {problem}')
            except _ITEM_FAILURES as exc:
                self._log(f'run {r.key}: engagement window: {exc}')

    def _enforce_budgets(self, w, now):
        for r in Run.objects.filter(state=Run.State.ACTIVE, budget_paused_at=None, profile__token_budget__gt=0
                                    ).select_related('profile'):
            if not budget.over(r):
                continue
            if w is None:
                if ('budget', r.pk) not in self._limit_warned:
                    self._limit_warned.add(('budget', r.pk))
                    self._log(f'run {r.key} task {r.task_id}: token budget used up, but writes are paused, so the '
                              'board cannot pause it')
                continue
            try:
                if budget.enforce(w, r, now):
                    self._log(f'run {r.key} task {r.task_id}: paused, token budget of {budget.budget(r):,} used')
            except _ITEM_FAILURES as exc:
                self._log(f'run {r.key}: token budget: {exc}')

    def _notify(self, now):
        try:
            sent = notify.notify(now)
        except (smtplib.SMTPException, OSError, ValueError) as exc:
            if str(exc) != self._notify_error:
                self._log(f'notify: sending failed, will retry: {exc}')
            self._notify_error = str(exc)
            return
        if self._notify_error:
            self._log('notify: sending works again')
            self._notify_error = ''
        if sent:
            self._log(f'notify: emailed {sent} new item(s)')

    def _report(self, r, res):
        live, parts = r.live, []
        if res.new_findings:
            parts.append(f'{res.new_findings} new finding(s)')
        if res.new_questions or live.get('open_questions'):
            parts.append(f'{live.get("open_questions", 0)} operator question(s) waiting')
        if live.get('pending_approvals'):
            parts.append(f'{live["pending_approvals"]} approval(s) pending')
        if not live.get('guards_ok', True):
            parts.append(f'WARNING: guardrail broken in ARTEX ({guard_text(live)})')
        if res.final:
            parts.append(f'finished and fully ingested ({r.end_reason})')
        if parts:
            self._log(f'run {r.key} task {r.task_id}: {", ".join(parts)}')

    def _log(self, msg):
        if self.out is not None:
            self.out.write(f'{self.now().astimezone(dt.UTC):%Y-%m-%dT%H:%M:%SZ} {msg}\n')
            self.out.flush()
