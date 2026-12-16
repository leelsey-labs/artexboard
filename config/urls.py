# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.contrib import admin
from django.urls import include, path
from django.views.generic import RedirectView


urlpatterns = [
    path('', RedirectView.as_view(pattern_name='admin:index', permanent=False)),
    path('reports/', include('reports.urls')),
    path('search/', include('search.urls')),
    path('metrics', include('scheduler.urls')),
    path('admin/', include('accounts.urls')),
    path('admin/', admin.site.urls),
]
