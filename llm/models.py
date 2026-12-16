# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.db import models


class Profile(models.Model):
    """ARTEX keeps its LLM profiles; the board has no table for them. This model only carries the admin entry and
    the permissions."""

    class Meta:
        managed = False
        default_permissions = ('view',)
        permissions = [('manage_llm', 'Can change ARTEX LLM profiles and the failover pool')]
        verbose_name = 'LLM profile'
