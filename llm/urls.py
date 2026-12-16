# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from . import views

app_name = 'llm'

urlpatterns = [
    path('', views.overview, name='list'),
    path('add/', views.edit, name='add'),
    path('pool/', views.pool, name='pool'),
    path('<int:pid>/', views.edit, name='change'),
    path('<int:pid>/delete/', views.remove, name='delete'),
    path('<int:pid>/do/<str:action>/', views.action, name='action'),
]
