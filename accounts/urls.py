# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.urls import path

from . import account, views

app_name = 'accounts'
urlpatterns = [
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('login/verify/', views.verify_view, name='verify'),
    path('login/enrol/', views.enrol_view, name='enrol'),
    path('login/sso/', views.sso_start, name='sso'),
    path('login/sso/callback/', views.sso_callback, name='sso_callback'),
    path('account/', account.account_view, name='account'),
    path('account/password/', account.password_view, name='password'),
    path('account/authenticator/', views.enrol_view, name='replace'),
    path('account/recovery-codes/', account.recovery_view, name='recovery'),
    path('account/two-step/off/', account.disable_view, name='disable'),
    path('password-reset/', account.ResetRequest.as_view(), name='reset'),
    path('password-reset/sent/', account.ResetSent.as_view(), name='reset_sent'),
    path('password-reset/<uidb64>/<token>/', account.ResetConfirm.as_view(), name='reset_confirm'),
    path('password-reset/done/', account.ResetDone.as_view(), name='reset_done'),
]
