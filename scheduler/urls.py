# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from . import views

app_name = 'scheduler'

urlpatterns = [
    path('', views.schedule_list, name='list'),
    path('add/', views.edit, name='add'),
    path('<int:pk>/', views.edit, name='edit'),
    path('<int:pk>/delete/', views.delete, name='delete'),
]
