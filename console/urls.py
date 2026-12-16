# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from .views import index

app_name = 'console'

urlpatterns = [
    path('', index.index, name='index'),
]
