# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from .views import archives, index, intercept, sessions, tasks

app_name = 'console'

T = 'tasks/<str:task_id>/'

urlpatterns = [
    path('', index.index, name='index'),
    path('tasks/', tasks.task_list, name='tasks'),
    path('tasks/bulk/', tasks.bulk, name='task_bulk'),
    path('categories/', tasks.categories, name='categories'),
    path('archives/', archives.archive_list, name='archives'),
    path('archives/bulk/', archives.archive_bulk, name='archive_bulk'),
    path('intercept/', intercept.overview, name='intercept'),
    path('intercept/history/', intercept.history, name='history'),
    path('intercept/rules/add/', intercept.rule_edit, name='rule_add'),
    path('intercept/rules/<str:rule_id>/', intercept.rule_edit, name='rule_edit'),
    path('intercept/rules/<str:rule_id>/<slug:what>/', intercept.rule_action, name='rule_action'),
    path('intercept/assets/add/', intercept.asset_rule_edit, name='asset_rule_add'),
    path('intercept/assets/<str:rule_id>/', intercept.asset_rule_edit, name='asset_rule_edit'),
    path('intercept/assets/<str:rule_id>/<slug:what>/', intercept.asset_rule_action, name='asset_rule_action'),
    path('intercept/judge/', intercept.judge_edit, name='judge'),
    path('intercept/tools/', intercept.tools_edit, name='tools'),
    path('intercept/exemptions/', intercept.exemptions_edit, name='exemptions'),
    path('intercept/pending/<str:approval_id>/always-allow/', intercept.always_allow, name='always_allow'),
    path(T, tasks.detail, name='task'),
    path(T + 'do/<slug:action>/', tasks.task_do, name='task_do'),
    path(T + 'goals/<str:goal_id>/waive/', tasks.goal_waive, name='goal_waive'),
    path(T + 'intents/<str:intent_id>/cancel/', tasks.intent_cancel, name='intent_cancel'),
    path(T + 'intents/<str:intent_id>/message/', sessions.message, name='intent_message'),
    path(T + 'scope/add/', tasks.scope_add, name='scope_add'),
    path(T + 'rules/add/', tasks.rule_add, name='task_rule_add'),
    path(T + 'loosen/<slug:what>/', tasks.loosen, name='loosen'),
    path(T + 'delete/', tasks.delete, name='task_delete'),
    path(T + 'sessions/', sessions.sessions, name='task_sessions'),
    path(T + 'activity/', sessions.feed, name='task_activity'),
    path(T + 'chat/', sessions.chat, name='task_chat'),
    path(T + 'chat/stop/', sessions.chat_stop, name='task_chat_stop'),
]
