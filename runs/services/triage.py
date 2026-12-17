# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""A person's review of one finding. ARTEX has no CVSS and only free-text classes, so scoring and classification are
set here. Triage changes only the board's own record, so it is audited but needs no version gate."""

from django.db import transaction
from django.utils import timezone

from audit.log import Log

from ..models import Finding
from .errors import InvalidInput, ServiceError
from .session import find_run

MAX_NOTE_RUNES = 2000


def triage(actor, run_ref, finding_id, *, cvss='', cwe=(), owasp=(), exclude=None, clear_class=False, note='',
           due_at=None, category=None):
    """Set any of: a CVSS v3.1 vector, CWE ids, OWASP ids (replacing the suggestion), exclusion from reports
    (exclude True or False; None leaves it), clear_class to drop classes set at triage, a reviewer note, and a
    report category (one of the configured categories; '' clears it, None leaves it)."""
    from reports.classify import active, valid_cwe, valid_owasp
    from reports.cvss import cvss_score

    cvss, cwe, owasp = (cvss or '').strip(), list(cwe or ()), list(owasp or ())
    value = None
    if cvss:
        try:
            value = cvss_score(cvss)
        except ValueError as exc:
            raise InvalidInput(str(exc)) from None
    for c in cwe:
        if not valid_cwe(c):
            raise InvalidInput(f'invalid CWE id {c!r} (want CWE-89)')
    for o in owasp:
        if not valid_owasp(o):
            raise InvalidInput(f'invalid OWASP id {o!r} (want A03:2021 or API1:2023)')
    if category:
        try:
            known = active()['categories']
        except ValueError as exc:
            raise InvalidInput(f'classification.json: {exc}') from None
        if category not in known:
            raise InvalidInput(f'unknown category {category!r}')
    note = (note or '').strip()
    if len(note) > MAX_NOTE_RUNES:
        raise InvalidInput(f'note exceeds {MAX_NOTE_RUNES} characters')
    run = find_run(run_ref)
    finding_id = str(finding_id)
    if not Finding.objects.filter(run=run, finding_id=finding_id, revisions__isnull=False).exists():
        raise ServiceError(f'run {run.key} has no finding {finding_id}')
    detail = {'run_key': run.key, 'cvss': cvss, 'cwe': ','.join(cwe), 'owasp': ','.join(owasp),
              'exclude': 'true' if exclude is True else '', 'include': 'true' if exclude is False else '',
              'clear_class': 'true' if clear_class else '', 'note': note, 'due_at': due_at,
              'category': category, 'clear_category': 'true' if category == '' else ''}
    if not any(v for k, v in detail.items() if k != 'run_key'):
        raise InvalidInput('triage needs at least one change')

    def apply():
        with transaction.atomic():
            f = Finding.objects.select_for_update().get(run=run, finding_id=finding_id)
            if cvss:
                f.cvss_vector, f.cvss_score = cvss, value
            if clear_class:
                f.cwe, f.owasp = [], []
            if cwe:
                f.cwe = cwe
            if owasp:
                f.owasp = owasp
            if exclude is not None:
                f.exclude = exclude
            if note:
                f.triage_note = note
            if category is not None:
                f.category = category
            if due_at:
                f.due_at = due_at
            f.triaged_by, f.triaged_at = actor, timezone.now()
            f.save()
            return f

    return Log(actor).do('finding.triage', finding_id, detail, apply)
