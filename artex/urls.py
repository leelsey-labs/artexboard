# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from . import views

app_name = 'artex'

urlpatterns = [
    path('', views.status, name='connection'),
    path('address/', views.address, name='address'),
    path('init/', views.init, name='init'),
    path('password/', views.password, name='password'),
    path('versions/', views.versions, name='versions'),
]
