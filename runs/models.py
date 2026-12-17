# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""artexboard's normalised record of check profiles, runs, findings, evidence and questions. Text that came from
ARTEX is stored as is and is untrusted: show it only through core.text or the report package."""

import re

from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models

from artex import client as artex

RUN_KEY = re.compile(r'^[a-z0-9]{8,64}$')
SLUG = r'^[a-z0-9][a-z0-9-]{0,62}$'
ENGAGEMENT = r'^[A-Za-z0-9._-]{1,64}$'


class CheckProfile(models.Model):
    """A versioned template for one kind of check. Text fields are Django templates over the target: base_url,
    hosts, run_key, profile_id, profile_version, and root_domain / engagement_id when the run has them. A field the
    run does not have is an error."""

    slug = models.CharField(max_length=63, validators=[RegexValidator(SLUG)])
    version = models.PositiveIntegerField(default=1)
    task_mode = models.CharField(max_length=16, blank=True, choices=[(m, m) for m in artex.TASK_MODES])
    coverage_profile = models.CharField(max_length=32, blank=True, choices=[(m, m) for m in artex.COVERAGE_PROFILES])
    coverage_risk_classes = models.JSONField(default=list, blank=True)
    # Required values: ARTEX auto-approves when turbo is omitted, and lets new hosts through without the gate.
    turbo = models.BooleanField(default=False, help_text='Must stay off: ARTEX auto-approves with turbo on.')
    target_gate = models.BooleanField(default=True, help_text='Must stay on: new hosts wait for operator approval.')
    timeout_seconds = models.PositiveIntegerField(help_text='Required: 0 means no time limit in ARTEX.')
    token_budget = models.PositiveBigIntegerField(
        default=0, help_text='Input and output tokens a run may use before the board pauses it; 0 for no budget.')
    plan_quiet_mode = models.BooleanField(null=True, blank=True)
    intercept_rules = models.JSONField(
        default=list, blank=True,
        help_text='Task-level asset rules: [{"kind": "domain_suffix", "action": "block", "pattern": '
                  '"payments.{{ root_domain }}", "note": "...", "enabled": true}]')
    scope = models.JSONField(
        default=list, blank=True,
        help_text='Operator-approved scope rows added after creation: [{"kind": "root_domain", "value": '
                  '"{{ root_domain }}", "reason": "..."}]. Sandbox egress opens only for these.')
    llm_profiles = models.JSONField(
        default=list, blank=True, verbose_name='LLM profiles',
        help_text='ARTEX LLM profile names in the order to try them: ["claude-main", "gpt-backup"]. Empty uses '
                  "ARTEX's active profile.")
    description_template = models.TextField(blank=True)
    goal_template = models.TextField(help_text='ARTEX requires at least 80 bytes and the target named in the goal.')
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=['slug', 'version'], name='unique_profile_version')]
        ordering = ['slug', '-version']

    def __str__(self):
        return f'{self.slug} v{self.version}'

    def clean(self):
        from .profiles import validate_profile
        try:
            validate_profile(self)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc


class Run(models.Model):
    class State(models.TextChoices):
        SUBMITTING = 'submitting', 'submitting'  # record written, task creation not confirmed
        SUBMIT_FAILED = 'submit_failed', 'submit failed'  # ARTEX definitely refused the task
        ACTIVE = 'active', 'active'  # the task exists and is not terminal
        FINISHED = 'finished', 'finished'  # ARTEX reports a terminal status; final ingest pending
        INGESTED = 'ingested', 'ingested'  # everything collected after the task ended
        REPORTED = 'reported', 'reported'  # a final report was published

    key = models.CharField(max_length=64, unique=True, validators=[RegexValidator(RUN_KEY.pattern)])
    profile = models.ForeignKey(CheckProfile, on_delete=models.PROTECT, related_name='runs')
    schedule = models.ForeignKey('scheduler.Schedule', null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name='runs')
    base_url = models.CharField(max_length=2048)
    hosts = models.JSONField(default=list)
    root_domain = models.CharField(max_length=253, blank=True)
    engagement = models.CharField(max_length=64, validators=[RegexValidator(ENGAGEMENT)])
    request = models.JSONField(help_text='The createTask request as sent.')
    scope = models.JSONField(default=list, blank=True,
                             help_text='Scope rows: kind, value, reason, added, item_id, error.')
    started_by = models.CharField(max_length=150)

    state = models.CharField(max_length=16, choices=State.choices, default=State.SUBMITTING)
    task_id = models.CharField(max_length=20, blank=True, db_index=True)
    artex_version = models.CharField(max_length=64, blank=True)
    live = models.JSONField(default=dict, blank=True, help_text='What the last sync observed.')
    goals = models.JSONField(default=list, blank=True)
    activity_cursor = models.BigIntegerField(default=0)
    outcome = models.JSONField(null=True, blank=True)
    end_reason = models.CharField(max_length=64, blank=True)
    last_error = models.TextField(blank=True)
    artex_report = models.TextField(blank=True, help_text="ARTEX's own Markdown report, kept verbatim.")
    lease_owner = models.CharField(max_length=32, blank=True, editable=False)
    lease_until = models.DateTimeField(null=True, blank=True, editable=False)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    ingested_at = models.DateTimeField(null=True, blank=True)
    extra_seconds = models.PositiveIntegerField(default=0, help_text='Time added through the board.')
    running_since = models.DateTimeField(null=True, blank=True,
                                         help_text="When a sync first saw the task run; the board's time limit "
                                                   'counts from here.')
    paused_seconds = models.PositiveIntegerField(default=0, help_text='Time the board saw the task paused, given '
                                                                      'back to its time limit.')
    paused_since = models.DateTimeField(null=True, blank=True, help_text='When the board saw the current pause begin.')
    limit_paused_at = models.DateTimeField(null=True, blank=True,
                                           help_text='When the board paused the task for running past its time limit.')
    extra_tokens = models.PositiveBigIntegerField(default=0, help_text='Tokens added to the budget through the board.')
    budget_paused_at = models.DateTimeField(null=True, blank=True,
                                            help_text='When the board paused the task for using up its token budget.')
    window_paused_at = models.DateTimeField(null=True, blank=True,
                                            help_text="When the board paused the task as its engagement's window "
                                                      'ended or the engagement was closed.')

    class Meta:
        ordering = ['-created_at']
        permissions = [
            ('start_run', 'Can start runs'),
            ('control_run', 'Can pause, resume, extend and stop runs'),
            ('decide_approval', 'Can decide ARTEX approvals'),
            ('answer_question', 'Can answer ARTEX questions'),
            ('publish_report', 'Can publish final reports'),
        ]

    def __str__(self):
        return self.key

    @property
    def profile_label(self):
        return f'{self.profile.slug} v{self.profile.version}'


class Question(models.Model):
    """An ask_operator request seen in the activity log."""

    run = models.ForeignKey(Run, on_delete=models.CASCADE, related_name='questions')
    seq = models.BigIntegerField()
    intent_id = models.CharField(max_length=20)
    ts = models.CharField(max_length=64, blank=True)
    text = models.TextField()
    answered = models.BooleanField(default=False)
    answer = models.TextField(blank=True)
    answered_by = models.CharField(max_length=150, blank=True)
    answered_at = models.DateTimeField(null=True, blank=True)
    request_id = models.CharField(max_length=128, blank=True)
    paused = models.BooleanField(default=False, help_text="ARTEX logged the intent's pause for this question.")
    resumed = models.BooleanField(default=False, help_text='The intent moved on, answered elsewhere.')

    class Meta:
        constraints = [models.UniqueConstraint(fields=['run', 'seq'], name='unique_question_seq')]
        ordering = ['run', 'seq']

    def __str__(self):
        return f'{self.run.key} intent {self.intent_id}'

    @property
    def open(self):
        return not self.answered and not self.resumed


class Finding(models.Model):
    """One ARTEX finding within a run, with its revisions, evidence and a person's triage. ARTEX has no CVSS and
    only free-text vulnerability classes, so a person confirms these."""

    run = models.ForeignKey(Run, on_delete=models.CASCADE, related_name='findings')
    finding_id = models.CharField(max_length=20)
    row_hash = models.CharField(max_length=64, blank=True)
    fingerprint = models.CharField(max_length=64, blank=True, db_index=True)
    data = models.JSONField(default=dict, help_text='The newest revision.')
    retests = models.JSONField(default=list, blank=True)
    cvss_vector = models.CharField(max_length=200, blank=True)
    cvss_score = models.FloatField(null=True, blank=True)
    cwe = models.JSONField(default=list, blank=True)
    owasp = models.JSONField(default=list, blank=True)
    category = models.CharField(max_length=80, blank=True, help_text='Report category set at triage.')
    exclude = models.BooleanField(default=False)
    triage_note = models.TextField(blank=True)
    triaged_by = models.CharField(max_length=150, blank=True)
    triaged_at = models.DateTimeField(null=True, blank=True)
    due_at = models.DateField(null=True, blank=True, help_text='When the customer agreed to fix it by.')
    first_seen = models.DateTimeField(auto_now_add=True)
    last_changed = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=['run', 'finding_id'], name='unique_run_finding')]
        permissions = [('act_finding', 'Can ask ARTEX to retest or dig into findings, and change them in ARTEX')]
        ordering = ['run', 'first_seen', 'finding_id']

    def __str__(self):
        return f'{self.finding_id} {self.data.get("name") or self.data.get("vulnclass") or ""}'.strip()

    def latest_evidence(self):
        return self.evidence.order_by('-fetched_at', '-id').first()


class FindingRevision(models.Model):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name='revisions')
    rev = models.PositiveIntegerField()
    captured_at = models.DateTimeField()
    hash = models.CharField(max_length=64)
    data = models.JSONField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=['finding', 'rev'], name='unique_finding_rev')]
        ordering = ['finding', 'rev']


class EvidencePackage(models.Model):
    """One downloaded md-zip export of a finding, kept content-addressed under DATA_DIR/evidence/<sha256>.zip."""

    class Verify(models.TextChoices):
        PASS = 'pass', 'pass'
        NO_BOUND_TRAFFIC = 'no-bound-traffic', 'no bound traffic'
        FAIL = 'fail', 'fail'
        NOT_RUN = 'not-run', 'not run'

    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name='evidence')
    sha256 = models.CharField(max_length=64)
    size = models.BigIntegerField()
    evidence_version = models.BigIntegerField()
    fetched_at = models.DateTimeField()
    verify = models.CharField(max_length=20, choices=Verify.choices, default=Verify.NOT_RUN)
    verify_note = models.TextField(blank=True)

    class Meta:
        ordering = ['finding', 'fetched_at', 'id']


class TrafficCapture(models.Model):
    """A HAR export of a run's recorded traffic, kept content-addressed under DATA_DIR/evidence/<sha256>.har. It
    holds raw requests and responses, so reading it needs the view_raw permission and is audited."""

    run = models.ForeignKey(Run, on_delete=models.CASCADE, related_name='traffic')
    sha256 = models.CharField(max_length=64)
    size = models.BigIntegerField()
    entries = models.PositiveIntegerField(default=0)
    matched = models.PositiveIntegerField(default=0)
    truncated = models.CharField(max_length=200, blank=True, help_text='Why ARTEX cut the export short, if it did.')
    captured_by = models.CharField(max_length=150)
    captured_at = models.DateTimeField()

    class Meta:
        ordering = ['run', '-captured_at', '-id']
