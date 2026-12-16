# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models

from runs.models import ENGAGEMENT, SLUG, CheckProfile


class Schedule(models.Model):
    """A check profile run against one target on a cron schedule. Each slot maps to a fixed run key, so a slot
    never starts two runs."""

    slug = models.CharField(max_length=63, unique=True, validators=[RegexValidator(SLUG)])
    profile = models.ForeignKey(CheckProfile, on_delete=models.PROTECT, related_name='schedules')
    cron = models.CharField(max_length=120, help_text='minute hour day-of-month month day-of-week')
    timezone = models.CharField(max_length=64, default='Europe/London')
    enabled = models.BooleanField(default=True)
    base_url = models.CharField(max_length=2048)
    hosts = models.JSONField(default=list, blank=True)
    root_domain = models.CharField(max_length=253, blank=True)
    engagement = models.CharField(max_length=64, validators=[RegexValidator(ENGAGEMENT)])
    # What the scheduler remembers.
    last_slot = models.DateTimeField(null=True, blank=True)
    last_run = models.CharField(max_length=64, blank=True)
    skipped = models.PositiveIntegerField(default=0, help_text='Slots not fired: too late or overlapping a run.')
    last_skip = models.CharField(max_length=16, blank=True, editable=False,
                                 choices=[('late', 'later than the grace period'),
                                          ('overlap', 'previous run not ended'),
                                          ('failed', 'could not be started')],
                                 help_text='Why the last slot did not start; empty when it started.')

    class Meta:
        ordering = ['slug']

    def __str__(self):
        return self.slug

    def clean(self):
        from .schedule import validate_schedule
        try:
            validate_schedule(self)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
