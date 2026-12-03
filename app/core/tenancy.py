"""Multi-tenant context helpers and organization access resolvers.

The active client organization for an HTTP request is bound to a contextvar by
``core.middleware.TenantMiddleware`` and cleared in ``finally``. Model save
hooks, scoping helpers, correlation queries and notification emitters inspect
``get_current_organization()`` when no explicit organization is passed.
"""
from __future__ import annotations

import contextvars

from django.db.models import Q

_current_org: contextvars.ContextVar = contextvars.ContextVar(
    '_grc_current_organization', default=None
)


def set_current_organization(org):
    """Bind the active Organization instance (or None for global mode)."""
    return _current_org.set(org)


def get_current_organization():
    """Return the active Organization for the current request/context, or None."""
    return _current_org.get()


def reset_current_organization(token) -> None:
    """Restore the previous contextvar token."""
    _current_org.reset(token)


def get_accessible_organizations(user):
    """Return the QuerySet of Organizations ``user`` is authorised to access."""
    from core.models import Organization

    if user is None or not getattr(user, 'is_authenticated', False):
        return Organization.objects.none()

    if getattr(user, 'is_superadmin', False):
        return Organization.objects.none()

    role = getattr(user, 'role', '')
    if role == user.ROLE_LEAD_AUDITOR:
        return (
            Organization.objects.filter(
                Q(created_by_auditor=user) | Q(memberships__user=user)
            )
            .distinct()
            .order_by('name')
        )

    if role == user.ROLE_AUDIT_ASSISTANT:
        return (
            Organization.objects.filter(
                memberships__user=user,
                status__in=('active', 'onboarding'),
            )
            .distinct()
            .order_by('name')
        )

    # COMPLIANCE_OFFICER (and any fallback non-auditor): locked strictly to 1 org
    org_ids = list(
        user.organization_memberships.values_list('organization_id', flat=True)[:1]
    )
    if org_ids:
        return Organization.objects.filter(pk__in=org_ids)
    dept = getattr(user, 'department', None)
    if dept and getattr(dept, 'organization_id', None):
        return Organization.objects.filter(pk=dept.organization_id)
    return Organization.objects.none()


def get_default_organization_for_user(user):
    """Return the single locked organization for a single-org user (Org Admin or Compliance Officer)."""
    if user is None or not getattr(user, 'is_authenticated', False):
        return None
    if getattr(user, 'is_compliance_officer', False) or getattr(user, 'is_org_admin', False):
        return get_accessible_organizations(user).first()
    return None


def user_can_access_organization(user, org_or_id) -> bool:
    """Return True if ``user`` is explicitly authorised for ``org_or_id``."""
    if user is None or not getattr(user, 'is_authenticated', False):
        return False
    if getattr(user, 'is_superadmin', False):
        return False
    org_id = getattr(org_or_id, 'pk', org_or_id)
    if org_id is None:
        return False
    try:
        org_id = int(org_id)
    except (TypeError, ValueError):
        return False
    return get_accessible_organizations(user).filter(pk=org_id).exists()


def resolve_object_organization(obj):
    """Walk common relations to resolve an operational model instance's Organization."""
    from django.db.models import Model

    if obj is None:
        return None
    if getattr(obj, 'organization', None) is not None:
        return obj.organization
    if obj.__class__.__name__ == 'Organization':
        return obj
    visited = set()
    curr = obj
    while curr is not None and id(curr) not in visited:
        visited.add(id(curr))
        org = getattr(curr, 'organization', None)
        if org is not None:
            return org
        for dept_attr in ('owner_dept', 'department'):
            dept = getattr(curr, dept_attr, None)
            if dept is not None and getattr(dept, 'organization', None) is not None:
                return dept.organization
        next_parent = None
        for rel in (
            'audit', 'risk', 'control', 'vendor', 'policy', 'asset',
            'evidence', 'assessment', 'finding', 'kri', 'ticket',
        ):
            parent = getattr(curr, rel, None)
            if isinstance(parent, Model) and parent is not curr:
                next_parent = parent
                break
        curr = next_parent
    return None


def assign_organization(obj) -> None:
    """Populate ``obj.organization`` from owner_dept/parent or current tenant context."""
    if not hasattr(obj, 'organization_id'):
        return
    if getattr(obj, 'organization_id', None) is not None:
        return
    org = resolve_object_organization(obj)
    if org is None:
        org = get_current_organization()
    if org is not None:
        obj.organization = org


def resolve_user_active_organization(user, organization=None):
    """Resolve explicit, context-bound, or Compliance-Officer-locked Organization."""
    if organization is not None:
        return organization
    active = get_current_organization()
    if active is not None:
        return active
    if user is not None and getattr(user, 'is_authenticated', False):
        return get_default_organization_for_user(user)
    return None


def organization_user_ids(org) -> set[int]:
    """Return user PKs belonging to ``org`` (memberships, creator, or org depts)."""
    if org is None or getattr(org, 'pk', None) is None:
        return set()
    from core.models import OrganizationMember, real_users

    member_ids = set(
        OrganizationMember.objects.filter(organization=org).values_list('user_id', flat=True)
    )
    if getattr(org, 'created_by_auditor_id', None):
        member_ids.add(org.created_by_auditor_id)
    dept_user_ids = set(
        real_users().filter(department__organization=org).values_list('pk', flat=True)
    )
    return member_ids | dept_user_ids


def organization_users_queryset(org, queryset=None):
    """Return real users scoped strictly to ``org``."""
    from core.models import real_users

    qs = real_users(queryset)
    if org is None or getattr(org, 'pk', None) is None:
        return qs.none()
    ids = organization_user_ids(org)
    if not ids:
        return qs.none()
    return qs.filter(pk__in=ids)


def organization_departments_queryset(org):
    """Return Departments belonging strictly to ``org``."""
    from core.models import Department

    if org is None or getattr(org, 'pk', None) is None:
        return Department.objects.none()
    return Department.objects.filter(organization=org).order_by('name')


def org_scoped_category_queryset(model_cls, org=None, *, include_shared_defaults=True):
    """Return Categories scoped strictly to ``org`` (never another tenant's)."""
    qs = model_cls.objects.all()
    if org is not None:
        if include_shared_defaults:
            return qs.filter(Q(organization=org) | Q(organization__isnull=True)).order_by('name')
        return qs.filter(organization=org).order_by('name')
    if include_shared_defaults:
        return qs.order_by('name')
    return qs.none()


def get_or_create_org_category(model_cls, name: str, *, organization=None, description: str = ''):
    """Safely look up or create a category inside ``organization`` without cross-org collisions."""
    clean = (name or '').strip()
    if organization is not None:
        existing = (
            model_cls.objects.filter(
                Q(organization=organization) | Q(organization__isnull=True),
                name__iexact=clean,
            )
            .order_by('-organization_id')
            .first()
        )
        if existing is not None:
            return existing, False
        return model_cls.objects.create(
            organization=organization,
            name=clean,
            description=description,
        ), True

    existing = model_cls.objects.filter(organization__isnull=True, name__iexact=clean).first()
    if existing is not None:
        return existing, False
    return model_cls.objects.create(
        organization=None,
        name=clean,
        description=description,
    ), True


def sync_user_organization_membership(user, *, org=None, invited_by=None) -> None:
    """Keep ``OrganizationMember`` aligned with ``user.department`` / active org."""
    from core.models import OrganizationMember, User

    if user is None or getattr(user, 'pk', None) is None or getattr(user, 'is_superadmin', False):
        return

    target_org = org or getattr(getattr(user, 'department', None), 'organization', None)
    if target_org is None:
        return

    role_in_org = (
        user.role
        if getattr(user, 'role', '') in (
            User.ROLE_LEAD_AUDITOR,
            User.ROLE_AUDIT_ASSISTANT,
            User.ROLE_ORG_ADMIN,
            User.ROLE_COMPLIANCE_OFFICER,
        )
        else User.ROLE_COMPLIANCE_OFFICER
    )
    if getattr(user, 'is_compliance_officer', False) or getattr(user, 'is_org_admin', False) or role_in_org in (User.ROLE_COMPLIANCE_OFFICER, User.ROLE_ORG_ADMIN):
        other_memberships = OrganizationMember.objects.filter(user=user).exclude(organization=target_org)
        if other_memberships.exists():
            from django.core.exceptions import ValidationError
            raise ValidationError(
                'A single-organization member (Organization Admin or Compliance Officer) '
                'cannot belong to multiple organizations.'
            )

    member, created = OrganizationMember.objects.get_or_create(
        user=user,
        organization=target_org,
        defaults={'role_in_org': role_in_org, 'invited_by': invited_by},
    )
    if not created and member.role_in_org != role_in_org:
        member.role_in_org = role_in_org
        member.save(update_fields=['role_in_org'])


def user_visible_notifications_queryset(user, queryset=None, *, organization=None):
    """Single source of truth for Notification visibility across tenants & roles."""
    from core.notifications import Notification

    qs = queryset if queryset is not None else Notification.objects.all()
    if user is None or not getattr(user, 'is_authenticated', False):
        return qs.none()

    if getattr(user, 'is_superadmin', False):
        return qs.none()

    org = resolve_user_active_organization(user, organization=organization)
    if org is not None:
        if not user_can_access_organization(user, org):
            return qs.none()
        org_cond = Q(organization=org) | (
            Q(organization__isnull=True) & Q(owner_dept__organization=org)
        )
        broadcast_cond = Q(recipient__isnull=True)
        has_org_oversight = (
            getattr(user, 'is_org_admin', False)
            or getattr(user, 'is_auditor', False)
            or bool(getattr(getattr(user, 'department', None), 'has_org_read_oversight', False))
        )
        if not has_org_oversight:
            dept_id = getattr(user, 'department_id', None)
            ann_guard = Q(owner_dept__isnull=True)
            if dept_id:
                ann_guard |= Q(owner_dept_id=dept_id)
            broadcast_cond &= (~Q(kind='announcement') | ann_guard)
        return qs.filter(org_cond & (broadcast_cond | Q(recipient=user)))

    if getattr(user, 'is_auditor', False):
        acc_ids = list(get_accessible_organizations(user).values_list('pk', flat=True))
        if not acc_ids:
            return qs.filter(recipient=user)
        acc_cond = Q(organization_id__in=acc_ids) | (
            Q(organization__isnull=True) & Q(owner_dept__organization_id__in=acc_ids)
        )
        return qs.filter(acc_cond & (Q(recipient__isnull=True) | Q(recipient=user)))

    # Legacy single-organization department scoping (no Organization objects linked)
    cond = Q(recipient=user)
    if getattr(user, 'department_id', None):
        cond |= Q(owner_dept_id=user.department_id)
    return qs.filter(cond)

