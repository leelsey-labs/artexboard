# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from . import views

app_name = 'reports'

urlpatterns = [
    path('<int:pk>/<str:name>', views.download, name='download'),
]
