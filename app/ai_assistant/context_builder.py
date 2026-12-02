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


from core.tenancy import (
    get_accessible_organizations,
    resolve_user_active_organization,
    user_can_access_organization,
    user_visible_notifications_queryset,
)


def allowed_ai_action_entities(user, organization=None) -> list[str]:
    """Return workspace entity types ``user`` is permitted to create via AI Co-Pilot."""
    if user is None or not getattr(user, 'is_authenticated', False):
        return []

    org = resolve_user_active_organization(user, organization=organization)
    if getattr(user, 'is_superadmin', False):
        return ['asset', 'risk', 'ticket', 'vendor', 'incident', 'control', 'policy']

    if org is not None:
        if not user_can_access_organization(user, org):
            return []
    elif getattr(user, 'is_auditor', False):
        if not get_accessible_organizations(user).exists():
            return []
    elif not getattr(user, 'department_id', None):
        return []

    if getattr(user, 'is_lead_auditor', False) or getattr(user, 'is_org_admin', False):
        return ['asset', 'risk', 'ticket', 'vendor', 'incident', 'control', 'policy']

    if getattr(user, 'is_audit_assistant', False):
        entities = ['asset', 'risk', 'vendor', 'incident', 'control', 'policy']
        if getattr(user, 'is_hod', False):
            entities.insert(2, 'ticket')
        return entities

    # Compliance Officer / department staff: no Vendors module access; Tickets require HOD
    entities = ['asset', 'risk', 'incident', 'control', 'policy']
    if getattr(user, 'is_hod', False):
        entities.insert(2, 'ticket')
    return entities


def build_tenant_grc_context(user, organization=None) -> dict:
    """Return a strictly tenant/department-and-role-scoped summary dict for the user."""
    org = resolve_user_active_organization(user, organization=organization)
    is_super = bool(getattr(user, 'is_superadmin', False))
    is_auditor = bool(getattr(user, 'is_auditor', False))
    is_co = bool(getattr(user, 'is_compliance_officer', False))

    if org is not None:
        org_name = org.name
    elif is_super:
        org_name = 'Platform Global Scope'
    elif is_auditor:
        acc_count = get_accessible_organizations(user).count()
        org_name = f'Assigned Client Portfolio ({acc_count} orgs)' if acc_count else 'No Assigned Organizations'
    elif getattr(user, 'department', None) is not None:
        org_name = user.department.name
    else:
        org_name = 'No Assigned Organization'

    assets = scope_queryset(Asset.objects.filter(is_active=True), user, organization=org)
    risks = scope_queryset(Risk.objects.exclude(status='closed'), user, organization=org)
    controls = scope_queryset(Control.objects.all(), user, organization=org)
    assessments = list(scope_queryset(ComplianceAssessment.objects.all(), user, organization=org))
    tickets = scope_queryset(
        Ticket.objects.exclude(status__in=('resolved', 'closed', 'cancelled')),
        user,
        organization=org,
    )
    incidents = scope_queryset(Incident.objects.exclude(status='closed'), user, organization=org)

    if is_co:
        findings_open = None
        findings_critical = None
        recent_vendors = []
        restricted_modules = ['vendors', 'vulnerabilities', 'kris']
    else:
        findings = scope_queryset(
            Finding.objects.exclude(status__in=Finding.CLOSED_STATUSES).select_related('vulnerability'),
            user,
            organization=org,
        )
        vendors = scope_queryset(Vendor.objects.all(), user, organization=org)
        findings_open = findings.count()
        findings_critical = findings.filter(vulnerability__cvss_severity='critical').count()
        recent_vendors = [
            f"{v.vendor_id or f'VEN-{v.pk}'}: {v.name[:50]}"
            for v in vendors.order_by('-id')[:5]
        ]
        restricted_modules = []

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

    notifs = user_visible_notifications_queryset(
        user,
        Notification.objects.filter(is_cleared=False, is_read=False),
        organization=org,
    ).order_by('-created_at')
    unread_notifications = [
        f"[{n.kind}] {n.title[:80]}"
        for n in notifs[:8]
    ]

    return {
        'organization_name': org_name,
        'user_role': getattr(user, 'role_label', 'User'),
        'allowed_actions': allowed_ai_action_entities(user, organization=org),
        'restricted_modules': restricted_modules,
        'assets_count': assets.count(),
        'findings_open': findings_open,
        'findings_critical': findings_critical,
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
