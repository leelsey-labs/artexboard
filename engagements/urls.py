# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from . import views

app_name = 'engagements'

urlpatterns = [
    path('', views.engagement_list, name='list'),
    path('add/', views.edit, name='add'),
    path('<int:pk>/', views.detail, name='detail'),
    path('<int:pk>/edit/', views.edit, name='edit'),
    path('<int:pk>/close/', views.close, {'closed': 1}, name='close'),
    path('<int:pk>/reopen/', views.close, {'closed': 0}, name='reopen'),
    path('<int:pk>/authorisation/', views.authorisation, name='authorisation'),
]
