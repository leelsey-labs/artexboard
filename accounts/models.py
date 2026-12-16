# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.conf import settings
from django.db import models
from django.utils import timezone


class TOTPDevice(models.Model):
    """The authenticator app a user confirmed with a code. A replacement is saved only once it is confirmed."""

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='totp')
    secret = models.CharField(max_length=64)
    last_step = models.BigIntegerField(default=0)  # newest accepted time step: no code is accepted twice
    confirmed_at = models.DateTimeField(default=timezone.now)

    class Meta:
        verbose_name = 'authenticator'


class RecoveryCode(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='recovery_codes')
    digest = models.CharField(max_length=64)
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=['user', 'digest'])]


class LoginFailure(models.Model):
    """A refused password, code or reset request, kept for the lockout window; the audit log keeps the history."""

    class Kind(models.TextChoices):
        PASSWORD = 'password', 'password'
        CODE = 'code', 'authentication code'
        RESET = 'reset', 'password reset'

    kind = models.CharField(max_length=16, choices=Kind.choices)
    username = models.CharField(max_length=254, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        ordering = ['-at']
        verbose_name = 'failed sign-in'
        indexes = [models.Index(fields=['kind', 'username', 'at']), models.Index(fields=['kind', 'ip', 'at'])]

    def __str__(self):
        return f'{self.get_kind_display()} for {self.username or "-"} from {self.ip or "unknown"}'


class ExternalIdentity(models.Model):
    """A single sign-on account, bound to a local user at its first sign-in and matched by subject after that."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='identities')
    issuer = models.CharField(max_length=255)
    subject = models.CharField(max_length=255)
    linked_at = models.DateTimeField(default=timezone.now)
    last_used = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name_plural = 'external identities'
        constraints = [models.UniqueConstraint(fields=['issuer', 'subject'], name='identity_once'),
                       models.UniqueConstraint(fields=['user', 'issuer'], name='identity_per_provider')]

    def __str__(self):
        return f'{self.subject} at {self.issuer}'
