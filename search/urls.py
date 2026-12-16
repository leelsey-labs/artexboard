# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from . import views

app_name = 'search'

urlpatterns = [
    path('', views.search_view, name='search'),
]
