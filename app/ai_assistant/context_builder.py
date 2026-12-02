"""Tenant-isolated GRC posture summary builder for AI Co-Pilot prompts."""
from __future__ import annotations

from assets.models import Asset
from controls.models import Control
from core.mixins import scope_queryset
from core.notifications import Notification
from frameworks.models import ComplianceAssessment
from incidents.models import Incident
from risks.models import Risk
from tickets.models import Ticket
from vendors.models import Vendor
from vulnerabilities.models import Finding


def build_tenant_grc_context(user, organization=None) -> dict:
    """Return a strictly tenant/department-scoped summary dict for the user."""
    org_name = getattr(organization, 'name', None) or 'Global / Multi-Tenant Scope'

    assets = scope_queryset(Asset.objects.filter(is_active=True), user, organization=organization)
    findings = scope_queryset(
        Finding.objects.exclude(status__in=Finding.CLOSED_STATUSES).select_related('vulnerability'),
        user,
        organization=organization,
    )
    risks = scope_queryset(Risk.objects.exclude(status='closed'), user, organization=organization)
    controls = scope_queryset(Control.objects.all(), user, organization=organization)
    assessments = list(scope_queryset(ComplianceAssessment.objects.all(), user, organization=organization))
    tickets = scope_queryset(
        Ticket.objects.exclude(status__in=('resolved', 'closed', 'cancelled')),
        user,
        organization=organization,
    )
    incidents = scope_queryset(Incident.objects.exclude(status='closed'), user, organization=organization)
    vendors = scope_queryset(Vendor.objects.all(), user, organization=organization)

    readiness_values = [
        a.readiness_percent for a in assessments if a.readiness_percent is not None
    ]
    avg_readiness = round(sum(readiness_values) / len(readiness_values)) if readiness_values else 0

    top_risks = [
        f'{r.title[:60]} (Score: {r.residual_score}/25)'
        for r in risks.order_by('-residual_score')[:3]
    ]
    recent_assets = [
        f"{a.asset_id or f'AST-{a.pk}'}: {a.name[:50]} ({a.environment})"
        for a in assets.order_by('-id')[:5]
    ]
    recent_tickets = [
        f"{t.ticket_id or f'TKT-{t.pk}'}: {t.title[:50]} ({t.get_status_display()})"
        for t in tickets.order_by('-id')[:5]
    ]
    recent_vendors = [
        f"{v.vendor_id or f'VEN-{v.pk}'}: {v.name[:50]}"
        for v in vendors.order_by('-id')[:5]
    ]
    from core.tenancy import user_visible_notifications_queryset

    notifs = user_visible_notifications_queryset(
        user,
        Notification.objects.filter(is_cleared=False, is_read=False),
        organization=organization,
    ).order_by('-created_at')
    unread_notifications = [
        f"[{n.kind}] {n.title[:80]}"
        for n in notifs[:8]
    ]

    return {
        'organization_name': org_name,
        'assets_count': assets.count(),
        'findings_open': findings.count(),
        'findings_critical': findings.filter(vulnerability__cvss_severity='critical').count(),
        'risks_active': risks.count(),
        'risks_breached': risks.filter(appetite_breached=True).count(),
        'controls_total': controls.count(),
        'controls_implemented': controls.filter(status='implemented').count(),
        'controls_effective': controls.filter(effectiveness_rating='effective').count(),
        'assessments_count': len(assessments),
        'avg_readiness': avg_readiness,
        'tickets_open': tickets.count(),
        'incidents_open': incidents.count(),
        'top_risks': top_risks,
        'recent_assets': recent_assets,
        'recent_tickets': recent_tickets,
        'recent_vendors': recent_vendors,
        'unread_notifications': unread_notifications,
        'unread_notifications_count': notifs.count(),
    }
