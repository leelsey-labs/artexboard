# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from .metrics import metrics_view

urlpatterns = [path('', metrics_view, name='metrics')]
