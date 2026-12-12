from django.contrib.auth import views as auth_views
from django.urls import path

from . import api, views

urlpatterns = [
    path('login/', auth_views.LoginView.as_view(template_name='ledger/login.html'), name='login'),
    path('logout/', auth_views.LogoutView.as_view(), name='logout'),
    path('', views.dashboard, name='dashboard'),
    path('issue/', views.issue, name='issue'),
    path('issue/<int:index>/done/', views.issue_done, name='issue_done'),
    path('issue/<int:index>/print/', views.issue_print, name='issue_print'),
    path('records/', views.records, name='records'),
    path('verify/', views.verify, name='verify'),
    path('verify/result/<int:log_id>/', views.verify_result, name='verify_result'),
    path('ledger/', views.ledger, name='ledger'),
    path('ledger/<int:index>/', views.block_detail, name='block_detail'),
    path('search/', views.search, name='search'),
    path('nodes/', views.nodes, name='nodes'),
    path('nodes/sync/', views.sync_now, name='sync_now'),
    path('nodes/integrity/', views.integrity, name='integrity'),
    path('users/', views.users, name='users'),
    path('users/<int:user_id>/toggle/', views.user_toggle, name='user_toggle'),
    path('profile/', views.profile, name='profile'),
    path('profile/logout-all/', views.logout_all, name='logout_all'),
    path('logs/', views.logs, name='logs'),
    path('logs/<str:kind>.csv', views.logs_csv, name='logs_csv'),

    # node-to-node API
    path('api/ping/', api.ping),
    path('api/blocks/', api.blocks_from),
    path('api/blocks/find/', api.find_block),
    path('api/blocks/receive/', api.receive_block),
    path('api/ledger/summary/', api.ledger_summary),
]
