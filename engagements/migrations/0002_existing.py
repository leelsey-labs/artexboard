# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.db import migrations


def seed(apps, schema_editor):
    """An engagement record for every engagement id runs and schedules already use. They start with no window,
    scope or authorisation, so nothing new runs under them until someone fills those in."""
    Engagement = apps.get_model('engagements', 'Engagement')
    Run = apps.get_model('runs', 'Run')
    Schedule = apps.get_model('scheduler', 'Schedule')
    slugs = set(Run.objects.values_list('engagement', flat=True)) | set(
        Schedule.objects.values_list('engagement', flat=True))
    for slug in sorted(s for s in slugs if s):
        Engagement.objects.get_or_create(slug=slug, defaults={'name': slug, 'client': slug,
                                                              'notes': 'Created from existing runs and schedules.'})


class Migration(migrations.Migration):

    dependencies = [
        ('engagements', '0001_initial'),
        ('runs', '0006_run_window_paused_at'),
        ('scheduler', '0003_schedule_last_skip_failed'),
    ]

    operations = [migrations.RunPython(seed, migrations.RunPython.noop)]
