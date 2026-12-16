# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Publish a run's report. A final report needs a passing quality gate and is recorded in the audit log; a draft
renders anyway, marked as a draft."""

from audit.log import Log
from runs.models import Run

from .render import default_template, load_template, report_id, write
from .snapshot import ReportError, build


class GateFailed(ReportError):
    def __init__(self, failures):
        self.failures = list(failures)
        super().__init__('the quality gate failed: ' + '; '.join(self.failures))


def publish(run, actor, *, draft=False, baseline=None, template=None, template_dir=None, now=None, data_dir=None,
            summary=''):
    """Render and write a report for run as actor. Returns (report, snapshot); raises GateFailed for a final
    report whose gate does not pass."""
    if not actor:
        raise ReportError('report: an actor is required')
    if baseline is not None and baseline.pk == run.pk:
        raise ReportError('a run cannot be its own baseline')
    if template is None:
        template = load_template(template_dir) if template_dir else default_template()
    snap = build(run, baseline, summary)
    if snap.gate and not draft:
        raise GateFailed(snap.gate)
    snap.draft = draft
    snap.hash()
    if draft:
        report, _, _ = write(snap, template, actor, now, data_dir)
        return report, snap

    def final():
        report, _, _ = write(snap, template, actor, now, data_dir)
        Run.objects.filter(pk=run.pk, state=Run.State.INGESTED).update(state=Run.State.REPORTED)
        run.refresh_from_db(fields=['state'])
        return report

    detail = {'run_key': run.key, 'engagement': run.engagement, 'template': template.name,
              'data_sha256': snap.data_sha256, 'findings': len(snap['findings'])}
    report = Log(actor).do('report.publish', report_id(snap, template), detail, final)
    return report, snap
