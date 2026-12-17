# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from . import views

app_name = 'reports'

urlpatterns = [
    path('', views.report_list, name='list'),
    path('<int:pk>/', views.detail, name='detail'),
    path('<int:pk>/print/', views.print_view, name='print'),
    path('<int:pk>/<str:name>', views.download, name='download'),
]
