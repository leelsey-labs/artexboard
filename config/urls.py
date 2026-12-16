# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.contrib import admin
from django.urls import include, path

from runs.views.home import home
from scheduler.metrics import metrics_view

urlpatterns = [
    path('', home, name='home'),
    path('', include('runs.urls')),
    path('', include('accounts.urls')),
    path('reports/', include('reports.urls')),
    path('schedules/', include('scheduler.urls')),
    path('search/', include('search.urls')),
    path('artex/', include('artex.urls')),
    path('llm/', include('llm.urls')),
    path('engagements/', include('engagements.urls')),
    path('console/', include('console.urls')),
    path('metrics', metrics_view, name='metrics'),
    path('admin/', admin.site.urls),
]
