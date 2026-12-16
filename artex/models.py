# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.db import models


class Connection(models.Model):
    """The ARTEX address and the server versions writes are allowed against, as set in the admin. One row; the
    password is kept in a file instead (artex.connection)."""

    url = models.CharField('address', max_length=200, blank=True)
    allowed_versions = models.JSONField(default=list, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.CharField(max_length=150, blank=True)

    class Meta:
        verbose_name = verbose_name_plural = 'ARTEX connection'
        default_permissions = ('view',)
        permissions = [('manage_connection', 'Can change the ARTEX connection, its password and allowed versions')]

    def __str__(self):
        return self.url or 'ARTEX connection'
