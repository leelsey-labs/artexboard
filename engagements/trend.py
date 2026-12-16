# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""How an engagement's findings change from run to run of the same target: what is new, what came back, and what
the latest run no longer found. Findings are matched by fingerprint; excluded ones are left out."""

from collections import defaultdict

from runs.models import Finding, Run

DONE = (Run.State.INGESTED, Run.State.REPORTED)


def trend(slug):
    runs = list(Run.objects.filter(engagement=slug, state__in=DONE).order_by('created_at'))
    prints = defaultdict(set)
    for run_id, fp in Finding.objects.filter(run__in=runs, exclude=False).exclude(fingerprint='').values_list(
            'run_id', 'fingerprint'):
        prints[run_id].add(fp)
    rows, last, seen = [], {}, defaultdict(set)
    for r in runs:
        now, before = prints[r.pk], prints[last[r.base_url].pk] if r.base_url in last else None
        rows.append({'run': r, 'total': len(now),
                     'new': len(now - seen[r.base_url]),
                     'back': len((now & seen[r.base_url]) - (before or set())),
                     'kept': len(now & before) if before is not None else 0,
                     'gone': len(before - now) if before is not None else 0,
                     'first': before is None})
        seen[r.base_url] |= now
        last[r.base_url] = r
    open_now = sum(len(prints[r.pk]) for r in last.values())
    return {'rows': list(reversed(rows)), 'open': open_now, 'targets': len(last)}
