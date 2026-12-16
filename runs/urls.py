# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from .views import approvals, profiles, records, run

app_name = 'runs'

urlpatterns = [
    path('runs/', run.run_list, name='list'),
    path('runs/start/', run.start, name='start'),
    path('runs/bulk/', run.bulk, name='bulk'),
    path('runs/<int:pk>/', run.detail, name='detail'),
    path('runs/<int:pk>/extend/', run.extend, name='extend'),
    path('runs/<int:pk>/stop/', run.stop, name='stop'),
    path('runs/<int:pk>/publish/', run.publish, name='publish'),
    path('runs/<int:pk>/do/<str:action>/', run.action, name='action'),
    path('approvals/', approvals.approvals, name='approvals'),
    path('questions/', records.question_list, name='questions'),
    path('questions/<int:pk>/answer/', records.answer, name='answer'),
    path('findings/', records.finding_list, name='findings'),
    path('findings/<int:pk>/', records.finding, name='finding'),
    path('findings/<int:pk>/triage/', records.triage, name='triage'),
    path('profiles/', profiles.profile_list, name='profiles'),
    path('profiles/add/', profiles.edit, name='profile_add'),
    path('profiles/<int:pk>/', profiles.detail, name='profile'),
    path('profiles/<int:pk>/edit/', profiles.edit, name='profile_edit'),
    path('profiles/<int:pk>/new-version/', profiles.new_version, name='profile_version'),
]
