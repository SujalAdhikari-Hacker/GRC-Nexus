"""
Context processors that run on every page render.
Injects pending-action counts into every template's context.
"""


def pending_actions(request):
    user = getattr(request, 'user', None)
    if user is None or not user.is_authenticated:
        return {}
    if getattr(user, 'is_superadmin', False):
        zero = {'count': 0, 'items': []}
        return {
            'pending_assets': zero,
            'pending_vendors': zero,
            'pending_policies': zero,
            'pending_controls': zero,
            'pending_risks': zero,
            'pending_kris': zero,
            'pending_audits': zero,
            'pending_inventory_total': 0,
            'pending_risk_controls_total': 0,
            'pending_audit_total': 0,
        }

    from core.pending_actions import all_pending
    from core.tenancy import get_accessible_organizations, resolve_user_active_organization

    org = resolve_user_active_organization(user, organization=getattr(request, 'organization', None))
    if org is not None:
        p = all_pending(organization=org)
    elif getattr(user, 'is_superadmin', False):
        p = all_pending(dept=None, is_super=True)
    elif getattr(user, 'is_auditor', False):
        p = all_pending(organizations=list(get_accessible_organizations(user)))
    else:
        p = all_pending(dept=user.department, is_super=bool(user.is_superuser))

    result = {
        'pending_assets':   p['assets'],
        'pending_vendors':  p['vendors'],
        'pending_policies': p['policies'],
        'pending_controls': p['controls'],
        'pending_risks':    p['risks'],
        'pending_kris':     p['kris'],
        'pending_audits':   p['audits'],
    }

    # Section totals for the header dots
    result['pending_inventory_total'] = (
        p['assets']['count'] +
        p['vendors']['count'] +
        p['policies']['count']
    )
    result['pending_risk_controls_total'] = (
        p['risks']['count'] +
        p['controls']['count'] +
        p['kris']['count']
    )
    result['pending_audit_total'] = p['audits']['count']

    return result


_SNAPSHOT_ATTR = '_grc_notification_snapshot'


def _notification_snapshot(request):
    """Compute the notification snapshot once per request.

    Previously three separate context processors each called
    ``refresh_notifications`` (which walks every uncleared notification and
    runs a query per row) and re-counted unread notifications — three times
    per page render. The snapshot is now computed once and memoised on the
    request, and the expensive clear-rule sweep is throttled through the cache
    so it does not run on every single page view.
    """
    cached = getattr(request, _SNAPSHOT_ATTR, None)
    if cached is not None:
        return cached

    empty = {
        'recent_notifications': [],
        'unread_notification_count': 0,
        'notif_assets': 0, 'notif_vendors': 0, 'notif_policies': 0,
        'notif_risks': 0, 'notif_controls': 0, 'notif_kris': 0,
        'notif_findings': 0, 'notif_tickets': 0,
        'notif_section_inventory': 0,
        'notif_section_risk': 0,
        'notif_section_audit': 0,
    }

    user = getattr(request, 'user', None)
    if user is None or not user.is_authenticated or getattr(user, 'is_superadmin', False):
        setattr(request, _SNAPSHOT_ATTR, empty)
        return empty

    # A department-less account never sees org-wide notifications; the filter
    # below still keeps anything addressed to it directly.
    try:
        from django.db.models import Count

        from core.notification_registry import refresh_notifications_throttled
        from core.notifications import Notification
        from core.tenancy import (
            get_accessible_organizations,
            resolve_user_active_organization,
            user_visible_notifications_queryset,
        )

        org = resolve_user_active_organization(
            user, organization=getattr(request, 'organization', None)
        )
        if org is not None:
            refresh_notifications_throttled(organization=org)
        elif getattr(user, 'is_auditor', False):
            refresh_notifications_throttled(
                organizations=list(get_accessible_organizations(user))
            )
        else:
            refresh_notifications_throttled(
                dept=user.department,
                is_super=bool(user.is_superuser),
            )

        base = user_visible_notifications_queryset(
            user,
            Notification.objects.filter(is_cleared=False),
            organization=org,
        )

        recent = list(base.order_by('-created_at')[:5])

        unread = base.filter(is_read=False)
        unread_total = unread.count()

        # One GROUP BY over kind instead of eight COUNT queries.
        by_kind = dict(
            unread.values_list('kind').annotate(n=Count('id')).values_list('kind', 'n')
        )

        def count(*kinds):
            return sum(by_kind.get(k, 0) for k in kinds)

        notif_assets = count('asset_needs_vendor', 'asset_needs_owner', 'asset_needs_policies')
        notif_vendors = count('vendor_needs_assessment')
        notif_policies = count('policy_needs_approval', 'policy_review_due')
        notif_risks = count('risk_needs_assessment', 'risk_needs_controls')
        notif_controls = count('control_needs_testing', 'control_needs_mapping')
        notif_kris = count('kri_needs_reading')
        notif_findings = count(
            'audit_needs_lead', 'finding_needs_owner',
            'finding_needs_actions', 'action_needs_owner',
        )
        notif_tickets = count('ticket_unassigned')
        notif_incidents = count(
            'incident_open', 'incident_sla_breach', 'incident_breach_due',
        )

        snapshot = {
            'recent_notifications': recent,
            'unread_notification_count': unread_total,
            'notif_assets': notif_assets,
            'notif_vendors': notif_vendors,
            'notif_policies': notif_policies,
            'notif_risks': notif_risks,
            'notif_controls': notif_controls,
            'notif_kris': notif_kris,
            'notif_findings': notif_findings,
            'notif_tickets': notif_tickets,
            'notif_incidents': notif_incidents,
            'notif_section_inventory': notif_assets + notif_vendors + notif_policies,
            'notif_section_risk': notif_risks + notif_controls + notif_kris,
            'notif_section_audit': notif_findings,
            'notif_section_ops': notif_tickets + notif_incidents,
        }
    except Exception:
        snapshot = empty

    setattr(request, _SNAPSHOT_ATTR, snapshot)
    return snapshot


def notification_count(request):
    """Add unread notification count to every template's context."""
    snap = _notification_snapshot(request)
    return {'unread_notification_count': snap['unread_notification_count']}


def recent_notifications_context(request):
    """Add recent (5) notifications + unread count to every template."""
    snap = _notification_snapshot(request)
    return {
        'recent_notifications': snap['recent_notifications'],
        'unread_notification_count': snap['unread_notification_count'],
    }


def notification_sections(request):
    """Per-section and per-link unread notification counts for the sidebar."""
    snap = _notification_snapshot(request)
    return {k: v for k, v in snap.items() if k.startswith('notif_')}


def security_context(request):
    """Expose the per-response CSP nonce to templates.

    Inline ``<script>`` blocks must carry ``nonce="{{ csp_nonce }}"``; the
    security middleware sets the matching nonce in the response header.
    """
    return {'csp_nonce': getattr(request, 'csp_nonce', '')}


def user_preference_context(request):
    """Expose the current user's preferences to every template."""
    empty = {
        'user_theme_pref': 'system',
        'user_date_format': 'Y-m-d',
        'user_time_format': 'H:i',
        'user_timezone_pref': 'UTC',
    }
    user = getattr(request, 'user', None)
    if user is None or not user.is_authenticated:
        return empty
    try:
        from core.settings_model import UserPreference
        pref = UserPreference.get_for(user)
        if not pref:
            return empty
        return {
            'user_theme_pref': pref.theme or 'system',
            'user_date_format': pref.date_format or 'Y-m-d',
            'user_time_format': pref.time_format or 'H:i',
            'user_timezone_pref': pref.timezone or 'UTC',
        }
    except Exception:
        return empty


def tenant_context(request):
    """Expose active client organization, 4-tier RBAC flags, and hub-vs-client state."""
    from django.conf import settings

    user = getattr(request, 'user', None)
    is_auth = user is not None and getattr(user, 'is_authenticated', False)
    active_org = getattr(request, 'organization', None)
    accessible_orgs = getattr(request, 'accessible_organizations', [])
    is_superadmin = bool(is_auth and getattr(user, 'is_superadmin', False))
    can_switch = bool(is_auth and getattr(user, 'can_switch_organizations', False))
    is_comp_officer = False
    if is_auth and getattr(user, 'is_compliance_officer', False):
        if active_org is not None:
            is_comp_officer = True
        else:
            try:
                from core.mixins import _is_tenant_compliance_officer
                is_comp_officer = _is_tenant_compliance_officer(user)
            except Exception:
                is_comp_officer = False

    path = getattr(request, 'path', '') or ''
    is_hub_route = path.startswith((
        '/portfolio/',
        '/platform/',
        '/organizations/',
    ))

    in_workspace_hub = bool(
        is_auth
        and (
            is_superadmin
            or (
                can_switch
                and (
                    is_hub_route
                    or (
                        active_org is None
                        and (getattr(user, 'is_auditor', False) or bool(accessible_orgs))
                    )
                )
            )
        )
    )

    user_mfa_enabled = False
    if is_auth:
        try:
            from core.models import UserMFA
            user_mfa_enabled = UserMFA.objects.filter(user=user, enabled=True).exists()
        except Exception:
            user_mfa_enabled = False

    return {
        'active_organization': active_org,
        'accessible_organizations': accessible_orgs,
        'can_switch_organizations': can_switch,
        'in_workspace_hub': in_workspace_hub,
        'app_version': getattr(settings, 'APP_VERSION', '4.1.0'),
        'is_superadmin': is_superadmin,
        'is_lead_auditor': bool(is_auth and getattr(user, 'is_lead_auditor', False)),
        'is_audit_assistant': bool(is_auth and getattr(user, 'is_audit_assistant', False)),
        'is_org_admin': bool(is_auth and getattr(user, 'is_org_admin', False)),
        'can_admin_organization': bool(is_auth and getattr(user, 'can_admin_organization', False)),
        'is_compliance_officer': is_comp_officer,
        'can_final_approve': bool(is_auth and getattr(user, 'can_final_approve', False)),
        'user_mfa_enabled': user_mfa_enabled,
    }


def update_context(request):
    """Expose GitHub Release update status and per-release prompt flag for Superadmins."""
    from django.conf import settings

    empty = {
        'app_version': getattr(settings, 'APP_VERSION', '4.1.0'),
        'update_status': None,
        'update_available': False,
        'show_update_prompt': False,
    }
    user = getattr(request, 'user', None)
    if user is None or not getattr(user, 'is_authenticated', False):
        return empty
    if not getattr(user, 'is_org_admin', False):
        return empty

    try:
        from core.settings_model import UserPreference
        from core.updates import get_cached_release_status

        status = get_cached_release_status(auto_fetch=True)
        if not isinstance(status, dict):
            return empty
        update_available = bool(status.get('update_available'))
        latest = status.get('latest_version') or ''
        dismissed = ''
        if update_available:
            pref = UserPreference.get_for(user)
            dismissed = getattr(pref, 'dismissed_update_version', '') if pref else ''
        show_prompt = bool(update_available and latest and latest != dismissed)
        return {
            'app_version': getattr(settings, 'APP_VERSION', '4.1.0'),
            'update_status': status,
            'update_available': update_available,
            'show_update_prompt': show_prompt,
        }
    except Exception:
        return empty
