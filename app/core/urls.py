from django.urls import path, re_path
from .settings_views import settings_view, send_test_email, send_board_report_now, set_theme_preference
from .auth_views import (
    revoke_user_sessions,
    sign_out_all_devices,
    user_remove_mfa,
    user_reset_password,
)
from .email_views import EmailSettingsView, SendSMTPTestView
from .media import download_media
from .object_views import share_object, saved_view_save, saved_view_delete
from .notification_views import (
    NotificationListView, NotificationComposeView, notification_dismiss,
    notification_mark_read, notification_mark_all_read,
)
from .views import (
    DashboardView, global_search,
    UserListView, UserCreateView, UserUpdateView,
    DepartmentListView, DepartmentCreateView, DepartmentUpdateView,
    RolesPermissionsView,
    ExecutiveReportView,
    HelpView,
)
from .history_views import HistoryExportView, HistoryListView
from .service_run_views import ServiceRunListView
from .tenancy_views import (
    OrganizationCreateView,
    OrganizationFrameworksView,
    OrganizationMembersView,
    OrganizationUpdateView,
    PlatformAdminDashboardView,
    PortfolioDashboardView,
    exit_organization,
    platform_auditor_action,
    platform_create_lead_auditor,
    platform_create_org_admin,
    platform_org_status,
    switch_organization,
)
from .update_views import (
    SystemUpdatesView,
    check_updates_now,
    dismiss_update_prompt,
)
from .exchange_views import DataExchangeView, DataExportView
from .mfa_views import (
    mfa_disable, mfa_regenerate_backup_codes, mfa_setup, mfa_verify,
)

app_name = 'core'

urlpatterns = [
    path('', DashboardView.as_view(), name='dashboard'),
    path('portfolio/', PortfolioDashboardView.as_view(), name='portfolio'),
    path('organizations/switch/', switch_organization, name='org_switch'),
    path('organizations/exit/', exit_organization, name='org_exit'),
    path('organizations/new/', OrganizationCreateView.as_view(), name='org_create'),
    path('organizations/<int:pk>/edit/', OrganizationUpdateView.as_view(), name='org_update'),
    path('organizations/<int:pk>/members/', OrganizationMembersView.as_view(), name='org_members'),
    path('organizations/<int:pk>/frameworks/', OrganizationFrameworksView.as_view(), name='org_frameworks'),

    path('platform/', PlatformAdminDashboardView.as_view(), name='platform_dashboard'),
    path('platform/auditors/new/', platform_create_lead_auditor, name='platform_create_auditor'),
    path('platform/org-admins/new/', platform_create_org_admin, name='platform_create_org_admin'),
    path('platform/auditors/<int:pk>/action/', platform_auditor_action, name='platform_auditor_action'),
    path('platform/organizations/<int:pk>/status/', platform_org_status, name='platform_org_status'),

    path('system/updates/', SystemUpdatesView.as_view(), name='system_updates'),
    path('system/updates/check/', check_updates_now, name='system_updates_check'),
    path('system/updates/dismiss/', dismiss_update_prompt, name='system_updates_dismiss'),

    path('search/', global_search, name='search'),

    # Authorised media downloads (evidence, policy documents). Replaces raw
    # /media/ serving so files are department-scoped.
    re_path(r'^media/(?P<path>.+)$', download_media, name='secure_media'),

    path('reports/executive/', ExecutiveReportView.as_view(), name='executive_report'),

    path('admin-ui/users/', UserListView.as_view(), name='users_list'),
    path('admin-ui/users/new/', UserCreateView.as_view(), name='user_create'),
    path('admin-ui/users/<int:pk>/edit/', UserUpdateView.as_view(), name='user_update'),
    path('admin-ui/users/<int:pk>/reset-password/', user_reset_password, name='user_reset_password'),
    path('admin-ui/users/<int:pk>/revoke-sessions/', revoke_user_sessions, name='user_revoke_sessions'),
    path('admin-ui/users/<int:pk>/remove-mfa/', user_remove_mfa, name='user_remove_mfa'),

    path('admin-ui/departments/', DepartmentListView.as_view(), name='departments_list'),
    path('admin-ui/departments/new/', DepartmentCreateView.as_view(), name='department_create'),
    path('admin-ui/departments/<int:pk>/edit/', DepartmentUpdateView.as_view(), name='department_update'),

    path('admin-ui/roles/', RolesPermissionsView.as_view(), name='roles_permissions'),

    # Notifications
    path('notifications/', NotificationListView.as_view(), name='notifications'),
    path('notifications/new/', NotificationComposeView.as_view(), name='notification_compose'),
    path('notifications/<int:pk>/dismiss/', notification_dismiss, name='notification_dismiss'),
    path('notifications/<int:pk>/read/', notification_mark_read, name='notification_mark_read'),
    path('notifications/mark-all-read/', notification_mark_all_read, name='notification_mark_all_read'),
    path('settings/', settings_view, name='settings'),
    path('settings/theme/', set_theme_preference, name='set_theme_preference'),
    path('settings/email/', EmailSettingsView.as_view(), name='email_settings'),
    path('settings/email/test/', SendSMTPTestView.as_view(), name='send_smtp_test'),
    path('settings/test-email/', send_test_email, name='send_test_email'),
    path('settings/send-board-report/', send_board_report_now, name='send_board_report_now'),
    path('settings/sign-out-all/', sign_out_all_devices, name='sign_out_all_devices'),

    # Two-factor authentication
    path('mfa/setup/', mfa_setup, name='mfa_setup'),
    path('mfa/verify/', mfa_verify, name='mfa_verify'),
    path('mfa/disable/', mfa_disable, name='mfa_disable'),
    path('mfa/backup-codes/', mfa_regenerate_backup_codes,
         name='mfa_regenerate_backup_codes'),
    path('help/', HelpView.as_view(), name='help'),
    path('history/', HistoryListView.as_view(), name='history'),
    path('history/export/', HistoryExportView.as_view(), name='history_export'),
    path('data-exchange/', DataExchangeView.as_view(), name='data_exchange'),
    path('data-exchange/export/<slug:entity>/', DataExportView.as_view(), name='data_export'),
    path('admin-ui/service-runs/', ServiceRunListView.as_view(), name='service_runs'),

    # Object-level sharing (django-guardian)
    path(
        'share/<str:app_label>/<str:model_name>/<int:pk>/',
        share_object, name='object_share',
    ),

    # Per-user saved list views
    path('views/save/', saved_view_save, name='saved_view_save'),
    path('views/<int:pk>/delete/', saved_view_delete, name='saved_view_delete'),
]
