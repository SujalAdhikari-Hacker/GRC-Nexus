from django.urls import path
from .views import (
    FindingListView, FindingDetailView, FindingUpdateView, FindingDeleteView,
    finding_update_status,
    VulnerabilityListView, VulnerabilityDetailView,
    enrich_vulnerability_view, cascade_finding_view,
    LiveCVEFeedView,
    ManualVulnerabilityCreateView,
    ScannerImportView,
    sync_recent_cves_view,
)

app_name = 'vulnerabilities'

urlpatterns = [
    path('', FindingListView.as_view(), name='finding_list'),
    path('live/', LiveCVEFeedView.as_view(), name='live_feed'),
    path('sync-cves/', sync_recent_cves_view, name='sync_cves'),
    path('manual/new/', ManualVulnerabilityCreateView.as_view(), name='manual_create'),
    path('import/', ScannerImportView.as_view(), name='scanner_import'),
    path('findings/<int:pk>/', FindingDetailView.as_view(), name='finding_detail'),
    path('findings/<int:pk>/edit/', FindingUpdateView.as_view(), name='finding_update'),
    path('findings/<int:pk>/status/', finding_update_status, name='finding_update_status'),
    path('findings/<int:pk>/delete/', FindingDeleteView.as_view(), name='finding_delete'),
    path('findings/<int:pk>/create-risk/', cascade_finding_view, name='finding_cascade'),
    path('cves/', VulnerabilityListView.as_view(), name='vulnerability_list'),
    path('cves/<int:pk>/', VulnerabilityDetailView.as_view(), name='vulnerability_detail'),
    path('cves/<int:pk>/enrich/', enrich_vulnerability_view, name='vulnerability_enrich'),
]
