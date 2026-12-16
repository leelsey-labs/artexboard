# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models

ENGAGEMENT = r'^[A-Za-z0-9._-]{1,64}$'


class Engagement(models.Model):
    """One customer's authorised piece of work: what may be tested, when, and the signed authorisation that says
    so. Runs name it by slug. A run starts only inside its window, against targets in its scope and outside its
    exclusions, and the daemon pauses a run still going when the window ends or the engagement is closed."""

    slug = models.CharField(max_length=64, unique=True, validators=[RegexValidator(ENGAGEMENT)])
    name = models.CharField(max_length=200)
    client = models.CharField(max_length=200, help_text='The customer who authorised the work.')
    starts_at = models.DateTimeField(null=True, blank=True, help_text='Start of the authorised testing window.')
    ends_at = models.DateTimeField(null=True, blank=True, help_text='End of the authorised testing window.')
    scope = models.JSONField(
        default=list, blank=True,
        help_text='What may be tested: [{"kind": "domain", "value": "example.com", "note": "..."}]. Kinds: domain '
                  '(it and its subdomains), host (exactly), ip, cidr.')
    exclusions = models.JSONField(default=list, blank=True,
                                  help_text='What must not be tested, in the same form; it wins over scope.')
    authorisation_name = models.CharField(max_length=200, blank=True)
    authorisation_sha256 = models.CharField(max_length=64, blank=True)
    authorised_by = models.CharField(max_length=200, blank=True, help_text="The customer's signatory.")
    contact = models.TextField(blank=True, help_text='Who to call during testing, and how.')
    notes = models.TextField(blank=True)
    closed = models.BooleanField(default=False, help_text='A closed engagement starts no runs.')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.CharField(max_length=150, blank=True)

    class Meta:
        ordering = ['-updated_at']

    def __str__(self):
        return self.slug

    def clean(self):
        from .policy import validate_rows
        try:
            validate_rows(self.scope, 'scope')
            validate_rows(self.exclusions, 'exclusions')
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
        if self.starts_at and self.ends_at and self.ends_at <= self.starts_at:
            raise ValidationError('The window must end after it starts.')
