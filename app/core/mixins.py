"""
Shared view mixins and queryset scoping helpers.

Authorization rules live here so every view applies them the same way:

* superusers see everything;
* a user with a department sees their own department's records, plus any
  record explicitly flagged ``is_shared`` (where the model supports it);
* a user without a department sees nothing.

Never hand-roll ``if not user.is_superuser and user.department_id:`` in a
view — that pattern silently grants full visibility to department-less
accounts. Always call :func:`scope_queryset`.
"""
import csv
import re

from django import forms
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin
from django.db.models import Q
from django.http import HttpResponse
from django.shortcuts import redirect

from .input_validation import id_list, text

# Characters that spreadsheet programs treat as the start of a formula.
_FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r', '\n')
# ...but a plain number ('-2', '+5.5') or a bare dash is inert in Excel, and
# those are exactly what people type into "not applicable" fields. Escaping them
# would corrupt real data (a value of "-" must export as "-", not "'-").
_INERT_CELL = re.compile(r'^(?:[+-]?\d+(?:\.\d+)?|\.\d+|-+)$')


def _granted_pks(model, user):
    """PKs the user was explicitly granted object access to, memoised per request.

    ``scope_queryset`` runs on nearly every list and dashboard query, so the
    guardian lookup is cached on the (per-request) user object. Only the small
    set of shareable models is consulted; everything else returns ``None`` and
    is skipped entirely, keeping the common case at zero extra queries.
    """
    from .permissions import granted_object_ids, is_shareable

    if model is None or not is_shareable(model):
        return None
    cache = getattr(user, '_grc_shared_pks', None)
    if cache is None:
        cache = {}
        try:
            user._grc_shared_pks = cache
        except (AttributeError, TypeError):
            return None
    key = model._meta.label_lower
    if key not in cache:
        try:
            cache[key] = list(
                granted_object_ids(model, user).values_list('pk', flat=True)
            )
        except Exception:
            cache[key] = []
    return cache[key]


_OVERSIGHT_EXCLUDED_MODELS = {'core.usermfa', 'core.notification'}

_COMPLIANCE_OFFICER_READONLY_MODELS = frozenset({
    'audits.audit',
    'audits.evidencescore',
    'audits.controltest',
    'audits.auditfinding',
    'risks.riskappetite',
    'frameworks.framework',
    'frameworks.frameworkcontrol',
    'frameworks.complianceassessment',
    'frameworks.complianceassessmentitem',
})

_AUDIT_ASSISTANT_READONLY_MODELS = frozenset({
    'core.organization',
    'core.organizationmember',
    'frameworks.framework',
    'frameworks.frameworkcontrol',
})


def _org_lookup(model):
    """Return the ORM filter path to ``Organization`` for ``model``, or None."""
    if model is None:
        return None
    if model.__name__ == 'Organization':
        return 'pk'
    if hasattr(model, 'organization_id'):
        return 'organization'
    for rel in (
        'control', 'evidence', 'risk', 'vendor', 'assessment',
        'finding', 'policy', 'audit', 'kri', 'ticket', 'incident',
    ):
        if hasattr(model, f'{rel}_id'):
            return f'{rel}__organization'
    return None


def _active_org_for_user(user, organization=None):
    from .tenancy import get_current_organization, get_default_organization_for_user

    if organization is not None:
        return organization
    org = get_current_organization()
    if org is not None:
        return org
    if getattr(user, 'is_compliance_officer', False) or getattr(user, 'is_org_admin', False):
        return get_default_organization_for_user(user)
    return None


def _is_tenant_compliance_officer(user):
    if not getattr(user, 'is_compliance_officer', False):
        return False
    from .tenancy import get_current_organization, get_default_organization_for_user
    return bool(
        get_current_organization() is not None
        or get_default_organization_for_user(user) is not None
    )


def user_has_org_read(user):
    """True when ``user`` has org-wide read-only oversight (Audit/Compliance depts)."""
    if not getattr(user, 'is_authenticated', False):
        return False
    if getattr(user, 'is_superadmin', False):
        return False
    dept = getattr(user, 'department', None)
    return bool(dept and getattr(dept, 'has_org_read_oversight', False))


def scope_queryset(queryset, user, field='owner_dept', organization=None):
    """Return ``queryset`` limited to the tenant/department rows ``user`` may see."""
    from .tenancy import get_accessible_organizations, user_can_access_organization

    if not getattr(user, 'is_authenticated', False):
        return queryset.none()

    if getattr(user, 'is_superadmin', False):
        return queryset.none()

    model = getattr(queryset, 'model', None)
    org = _active_org_for_user(user, organization=organization)
    org_path = _org_lookup(model)

    if getattr(user, 'is_auditor', False):
        if not org_path:
            return queryset
        if org is not None:
            if not user_can_access_organization(user, org):
                return queryset.none()
            return queryset.filter(**{org_path: org})
        acc_ids = list(get_accessible_organizations(user).values_list('pk', flat=True))
        if not acc_ids:
            return queryset.none()
        return queryset.filter(**{f'{org_path}__in': acc_ids})

    # Organization Admin / Compliance Officer bound to their single organization
    if org is not None and org_path:
        if not user_can_access_organization(user, org):
            return queryset.none()
        return queryset.filter(**{org_path: org})

    # Legacy single-organization department scoping (when no Organization context exists)
    if (
        user_has_org_read(user)
        and (model is None or model._meta.label_lower not in _OVERSIGHT_EXCLUDED_MODELS)
    ):
        return queryset
    condition = Q()

    if getattr(user, 'department_id', None):
        condition = Q(**{field: user.department})
        if model is not None and hasattr(model, 'is_shared'):
            condition |= Q(is_shared=True)

    granted = _granted_pks(model, user)
    if granted:
        condition |= Q(pk__in=granted)

    if not condition:
        return queryset.none()
    return queryset.filter(condition)


def writable_queryset(queryset, user, field='owner_dept', organization=None):
    """Narrow ``queryset`` to rows ``user`` may *change*."""
    from .tenancy import get_accessible_organizations, user_can_access_organization

    if not getattr(user, 'is_authenticated', False):
        return queryset.none()

    model = getattr(queryset, 'model', None)
    label_lower = model._meta.label_lower if model is not None else ''
    org = _active_org_for_user(user, organization=organization)
    org_path = _org_lookup(model)

    if getattr(user, 'is_superadmin', False):
        return queryset.none()

    if getattr(user, 'is_audit_assistant', False) and label_lower in _AUDIT_ASSISTANT_READONLY_MODELS:
        return queryset.none()

    if _is_tenant_compliance_officer(user) and label_lower in _COMPLIANCE_OFFICER_READONLY_MODELS:
        return queryset.none()

    if getattr(user, 'is_auditor', False):
        if not org_path:
            return queryset
        if org is not None:
            if not user_can_access_organization(user, org):
                return queryset.none()
            return queryset.filter(**{org_path: org})
        acc_ids = list(get_accessible_organizations(user).values_list('pk', flat=True))
        if not acc_ids:
            return queryset.none()
        return queryset.filter(**{f'{org_path}__in': acc_ids})

    if org is not None and org_path:
        if not user_can_access_organization(user, org):
            return queryset.none()
        return queryset.filter(**{org_path: org})

    condition = Q()
    if getattr(user, 'department_id', None):
        condition |= Q(**{field: user.department})
    if model is not None:
        from .permissions import granted_object_ids

        change_pks = list(
            granted_object_ids(model, user, perms=('change',)).values_list(
                'pk', flat=True
            )
        )
        if change_pks:
            condition |= Q(pk__in=change_pks)

    if not condition:
        return queryset.none()
    return queryset.filter(condition)


def user_can_access(user, obj, field='owner_dept'):
    """Object-level counterpart to :func:`scope_queryset` (read access)."""
    from .tenancy import resolve_object_organization, user_can_access_organization

    if not getattr(user, 'is_authenticated', False):
        return False
    if getattr(user, 'is_superadmin', False):
        return False

    obj_org = resolve_object_organization(obj)
    if getattr(user, 'is_auditor', False):
        if obj_org is None:
            return False
        active_org = _active_org_for_user(user)
        if active_org is not None and active_org.pk != obj_org.pk:
            return False
        return user_can_access_organization(user, obj_org)

    if obj_org is not None:
        return user_can_access_organization(user, obj_org)

    if (
        user_has_org_read(user)
        and obj._meta.label_lower not in _OVERSIGHT_EXCLUDED_MODELS
    ):
        return True
    if getattr(obj, 'is_shared', False):
        return True
    obj_dept_id = getattr(obj, f'{field}_id', None)
    if user.department_id and obj_dept_id == user.department_id:
        return True

    from .permissions import user_has_object_perm

    return user_has_object_perm(user, obj)


def user_can_change(user, obj, field='owner_dept'):
    """Object-level **write** counterpart to :func:`user_can_access`."""
    from .tenancy import resolve_object_organization, user_can_access_organization

    if not getattr(user, 'is_authenticated', False):
        return False
    if getattr(user, 'is_superadmin', False):
        return False

    label_lower = obj._meta.label_lower
    if getattr(user, 'is_audit_assistant', False) and label_lower in _AUDIT_ASSISTANT_READONLY_MODELS:
        return False
    if _is_tenant_compliance_officer(user) and label_lower in _COMPLIANCE_OFFICER_READONLY_MODELS:
        return False

    obj_org = resolve_object_organization(obj)
    if getattr(user, 'is_auditor', False):
        if obj_org is None:
            return False
        active_org = _active_org_for_user(user)
        if active_org is not None and active_org.pk != obj_org.pk:
            return False
        return user_can_access_organization(user, obj_org)

    if obj_org is not None:
        return user_can_access_organization(user, obj_org)

    obj_dept_id = getattr(obj, f'{field}_id', None)
    if user.department_id and obj_dept_id == user.department_id:
        return True

    from .permissions import user_has_object_perm

    return user_has_object_perm(user, obj, perms=('change',))


def exclude_anonymous_user_from_form(form, user=None, organization=None):
    """Strip AnonymousUser and scope User/Department/org-owned pickers."""
    from .models import Department, User, real_users
    from .tenancy import organization_user_ids, resolve_user_active_organization

    is_auth = user is not None and getattr(user, 'is_authenticated', False)
    active_org = resolve_user_active_organization(user, organization=organization) if is_auth else organization

    for name, field in form.fields.items():
        if not (isinstance(field, forms.ModelChoiceField) and field.queryset is not None):
            continue
        model = field.queryset.model
        is_m2m = isinstance(field, forms.ModelMultipleChoiceField)
        instance = getattr(form, 'instance', None)

        if getattr(instance, 'pk', None) and hasattr(instance, name):
            if is_m2m:
                current_pks = list(getattr(instance, name).values_list('pk', flat=True))
            else:
                pk = getattr(instance, f'{name}_id', None)
                current_pks = [pk] if pk is not None else []
        else:
            current_pks = []

        if model is User:
            qs = real_users(field.queryset)
            if name in ('approved_by', 'approver'):
                approver_q = (
                    Q(is_hod=True)
                    | Q(is_superuser=True)
                    | Q(role__in=(User.ROLE_SUPERADMIN, User.ROLE_LEAD_AUDITOR))
                )
                if current_pks:
                    approver_q |= Q(pk__in=current_pks)
                qs = qs.filter(approver_q)
            if active_org is not None:
                member_ids = organization_user_ids(active_org)
                org_q = Q(pk__in=member_ids)
                if (
                    is_auth
                    and not getattr(user, 'is_org_admin', False)
                    and not getattr(user, 'is_auditor', False)
                    and not getattr(user, 'is_superadmin', False)
                ):
                    if getattr(user, 'department_id', None):
                        org_q &= Q(department_id=user.department_id)
                    else:
                        org_q = Q(pk__in=[])
                if current_pks:
                    org_q |= Q(pk__in=current_pks)
                qs = qs.filter(org_q)
            elif is_auth and getattr(user, 'is_auditor', False):
                qs = qs.filter(pk__in=current_pks) if current_pks else qs.none()
            elif is_auth and not user.is_superuser:
                dept_q = (
                    Q(department_id=user.department_id)
                    if getattr(user, 'department_id', None)
                    else Q(pk__in=[])
                )
                if current_pks:
                    dept_q |= Q(pk__in=current_pks)
                qs = qs.filter(dept_q)
            field.queryset = qs
        elif model is Department and is_auth:
            if active_org is not None:
                dept_q = Q(organization=active_org)
                if current_pks:
                    dept_q |= Q(pk__in=current_pks)
                field.queryset = field.queryset.filter(dept_q)
                if name in ('owner_dept', 'department') and not is_m2m and not current_pks:
                    default_dept = active_org.get_default_department()
                    field.initial = default_dept.pk
            elif getattr(user, 'is_auditor', False):
                field.queryset = field.queryset.filter(pk__in=current_pks) if current_pks else field.queryset.none()
            elif not user.is_superuser:
                dept_q = (
                    Q(pk=user.department_id)
                    if getattr(user, 'department_id', None)
                    else Q(pk__in=[])
                )
                if current_pks:
                    dept_q |= Q(pk__in=current_pks)
                field.queryset = field.queryset.filter(dept_q)
                if name in ('owner_dept', 'department') and not is_m2m:
                    if current_pks:
                        field.disabled = True
                    elif getattr(user, 'department_id', None):
                        field.initial = user.department_id
                        field.disabled = True
        elif model.__name__ in ('AssetCategory', 'RiskCategory', 'PolicyCategory') and is_auth:
            from .tenancy import org_scoped_category_queryset

            cat_qs = org_scoped_category_queryset(model, active_org)
            if current_pks:
                cat_qs = (cat_qs | field.queryset.filter(pk__in=current_pks)).distinct()
            field.queryset = cat_qs
        elif (
            (hasattr(model, 'owner_dept') or hasattr(model, 'organization'))
            and is_auth
            and (active_org is not None or not user.is_superuser)
        ):
            scoped = scope_queryset(field.queryset, user, organization=active_org)
            if current_pks:
                scoped = (scoped | field.queryset.filter(pk__in=current_pks)).distinct()
            field.queryset = scoped
    return form


def csv_safe(value):
    """Neutralise spreadsheet formula injection in exported cells.

    A leading ``=``, ``@``, tab or line break always starts a formula, as do
    ``+`` and ``-`` — unless the cell is just a number or a bare dash, which
    cannot execute anything.
    """
    if value is None:
        return ''
    text = str(value)
    stripped = text.lstrip()
    if not stripped:
        return text
    head = stripped[:1]
    if head in _FORMULA_PREFIXES:
        if head in ('+', '-') and _INERT_CELL.match(stripped):
            return text
        return "'" + text
    return text


class DepartmentScopedMixin(LoginRequiredMixin):
    department_field = 'owner_dept'

    def get_queryset(self):
        return scope_queryset(
            super().get_queryset(), self.request.user, self.department_field
        )

    def get_paginate_by(self, queryset):
        """Respect the user's items_per_page preference if set."""
        try:
            pref = getattr(self.request.user, 'preference', None)
            if pref and pref.items_per_page:
                return pref.items_per_page
        except Exception:
            pass
        return super().get_paginate_by(queryset)


class ChangeScopedMixin(DepartmentScopedMixin):
    """Scope *write* views (update / delete) to objects the user may change.

    ``DepartmentScopedMixin`` unions in read-only shares and ``is_shared``,
    which is correct for lists and detail pages but wrong for a mutation: a
    view-only share must never open an edit form, a delete confirmation, or a
    status endpoint. This narrows the queryset to the user's own department
    plus explicit ``change`` grants.
    """

    def get_queryset(self):
        return writable_queryset(
            super().get_queryset(), self.request.user, self.department_field
        )


class HODOrSuperuserMixin(LoginRequiredMixin, UserPassesTestMixin):
    """Organization Admins, Lead Auditors, and Department HODs (never Superadmin)."""

    def test_func(self):
        user = self.request.user
        return user.is_authenticated and not getattr(user, 'is_superadmin', False) and (
            getattr(user, 'is_org_admin', False)
            or getattr(user, 'is_lead_auditor', False)
            or user.is_hod
        )


class OrgAdminOnlyMixin(LoginRequiredMixin, UserPassesTestMixin):
    """Strictly Organization Admins locked to a single organization."""

    def test_func(self):
        user = self.request.user
        if not user.is_authenticated or not getattr(user, 'is_org_admin', False):
            return False
        from .tenancy import resolve_user_active_organization

        return resolve_user_active_organization(
            user, organization=getattr(self.request, 'organization', None)
        ) is not None


OrgAdminOrSuperuserMixin = OrgAdminOnlyMixin


class SuperadminOrOrgAdminMixin(LoginRequiredMixin, UserPassesTestMixin):
    """Platform Superadmins or an Organization Admin locked to one organization."""

    def test_func(self):
        user = self.request.user
        if not user.is_authenticated:
            return False
        if getattr(user, 'is_superadmin', False):
            return True
        if getattr(user, 'is_org_admin', False):
            from .tenancy import resolve_user_active_organization

            return resolve_user_active_organization(
                user, organization=getattr(self.request, 'organization', None)
            ) is not None
        return False


class AuditorOnlyMixin(LoginRequiredMixin, UserPassesTestMixin):
    """External Lead Auditors and Audit Assistants only."""

    def test_func(self):
        user = self.request.user
        return user.is_authenticated and getattr(user, 'is_auditor', False)


class LeadAuditorOnlyMixin(LoginRequiredMixin, UserPassesTestMixin):
    """External Lead Auditors only."""

    def test_func(self):
        user = self.request.user
        return user.is_authenticated and getattr(user, 'is_lead_auditor', False)


LeadAuditorOrSuperadminMixin = LeadAuditorOnlyMixin
AuditorOrSuperadminMixin = AuditorOnlyMixin


class FinalApprovalMixin(LoginRequiredMixin, UserPassesTestMixin):
    """Only Lead Auditors can execute final audit/evidence sign-off."""

    def test_func(self):
        user = self.request.user
        return user.is_authenticated and getattr(user, 'can_final_approve', False)


class TenantAuditorWriteMixin(LoginRequiredMixin, UserPassesTestMixin):
    """Allow auditors, Org Admins, and legacy non-tenant users; block Superadmin & tenant Compliance Officers."""

    def test_func(self):
        user = self.request.user
        if not user.is_authenticated:
            return False
        if getattr(user, 'is_superadmin', False):
            return False
        if _is_tenant_compliance_officer(user):
            return False
        return True


class DepartmentPinnedMixin:
    """Keep a record's owning organization & department under the server's control."""

    dept_fields = ('owner_dept', 'department')

    def get_form(self, form_class=None):
        form = super().get_form(form_class)
        req = getattr(self, 'request', None)
        user = getattr(req, 'user', None)
        org = getattr(req, 'organization', None)
        return exclude_anonymous_user_from_form(form, user=user, organization=org)

    def get_object(self, queryset=None):
        obj = super().get_object(queryset=queryset)
        field = next((f for f in self.dept_fields if hasattr(obj, f'{f}_id')), None)
        self._pinned_field = field
        self._pinned_original_id = getattr(obj, f'{field}_id') if field else None
        self._pinned_org_id = getattr(obj, 'organization_id', None)
        return obj

    def form_valid(self, form):
        user = self.request.user
        active_org = _active_org_for_user(
            user, organization=getattr(self.request, 'organization', None),
        )
        if not getattr(user, 'is_superadmin', False):
            field = getattr(self, '_pinned_field', None)
            if field is not None:
                if active_org is None:
                    setattr(form.instance, f'{field}_id', self._pinned_original_id)
                else:
                    current_dept = getattr(form.instance, field, None)
                    if current_dept is not None and getattr(current_dept, 'organization_id', None) != active_org.pk:
                        setattr(form.instance, f'{field}_id', self._pinned_original_id)
                if hasattr(form.instance, 'organization_id') and self._pinned_org_id:
                    form.instance.organization_id = self._pinned_org_id
            else:
                instance = form.instance
                if hasattr(instance, 'organization_id') and active_org is not None:
                    instance.organization = active_org
                field = next(
                    (f for f in self.dept_fields if hasattr(instance, f'{f}_id')),
                    None,
                )
                if field is not None:
                    if active_org is not None:
                        current_dept = getattr(instance, field, None)
                        if current_dept is None or getattr(current_dept, 'organization_id', None) != active_org.pk:
                            setattr(instance, field, active_org.get_default_department())
                    else:
                        setattr(instance, field, user.department)
        elif active_org is not None and hasattr(form.instance, 'organization_id'):
            if not getattr(form.instance, 'organization_id', None):
                form.instance.organization = active_org
            field = next(
                (f for f in self.dept_fields if hasattr(form.instance, f'{f}_id')),
                None,
            )
            if field is not None:
                current_dept = getattr(form.instance, field, None)
                if current_dept is None or getattr(current_dept, 'organization_id', None) != active_org.pk:
                    setattr(form.instance, field, active_org.get_default_department())
        return super().form_valid(form)


# Back-compat alias — the mixin now guards updates as well as creates, so every
# existing ``DepartmentCreateMixin`` create view inherits the stricter rules.
DepartmentCreateMixin = DepartmentPinnedMixin


class SuperuserOnlyMixin(LoginRequiredMixin, UserPassesTestMixin):
    """Only superadmins."""

    def test_func(self):
        return self.request.user.is_authenticated and getattr(
            self.request.user, 'is_superadmin', False
        )


SuperadminOnlyMixin = SuperuserOnlyMixin


class CsvExportMixin:
    csv_filename = 'export.csv'
    csv_fields = []

    def get(self, request, *args, **kwargs):
        if request.GET.get('export') == 'csv':
            return self.export_csv()
        return super().get(request, *args, **kwargs)

    def export_csv(self):
        response = HttpResponse(content_type='text/csv; charset=utf-8')
        response['Content-Disposition'] = f'attachment; filename="{self.csv_filename}"'
        response.write('\ufeff')

        writer = csv.writer(response)
        writer.writerow([h for h, _ in self.csv_fields])

        for obj in self.get_queryset():
            row = []
            for _, attr in self.csv_fields:
                if callable(attr):
                    val = attr(obj)
                else:
                    val = getattr(obj, attr, '')
                    # Model methods referenced by name (e.g. 'get_status_display')
                    # resolve to a callable - call it, otherwise Django's
                    # ``partialmethod``-based ``get_FOO_display`` helpers would be
                    # written out as their ``functools.partial(...)`` repr.
                    if callable(val):
                        val = val()
                row.append(csv_safe(val))
            writer.writerow(row)
        return response


class SavedViewsMixin:
    """Expose a user's saved list filters on a ``ListView``.

    The chrome lives in ``base.html`` (guarded by ``supports_saved_views``), so a
    list page only needs to add this mixin — no template edits. The model is
    taken from ``self.model`` unless ``saved_view_model`` overrides it.
    """

    def saved_view_key(self):
        model = getattr(self, 'saved_view_model', None) or getattr(self, 'model', None)
        if model is None:
            return None
        return model._meta.label_lower

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        key = self.saved_view_key()
        user = getattr(self.request, 'user', None)
        if not key or user is None or not user.is_authenticated:
            return ctx

        from .models import SavedView

        params = self.request.GET.copy()
        params.pop('page', None)
        ctx['supports_saved_views'] = True
        ctx['saved_view_key'] = key
        ctx['saved_view_current_query'] = params.urlencode()
        ctx['saved_view_list'] = SavedView.objects.filter(
            user=user, model_label=key
        ).order_by('name')
        return ctx


class BulkActionsMixin:
    """Handle checkbox-driven bulk updates posted from a list page.

    Subclasses declare ``bulk_actions``::

        bulk_actions = {
            'set_status': {
                'label': 'Set status',
                'field': 'status',
                'choices': Model.STATUS_CHOICES,   # or a callable
            },
            'delete': {'label': 'Delete', 'delete': True},
        }

    The toolbar posts ``bulk_action`` (the key), ``bulk_value`` (for field
    actions) and repeated ``selected`` checkboxes. Rows come from the same
    department-scoped queryset the list uses, so a crafted POST can never touch
    a record the user cannot already see. Only server-declared field names and
    choice values are ever written.
    """

    bulk_actions = {}

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        if self.bulk_actions:
            defs = []
            for key, spec in self.bulk_actions.items():
                choices = spec.get('choices', [])
                if callable(choices):
                    choices = choices()
                is_delete = bool(spec.get('delete'))
                defs.append({
                    'key': key,
                    'label': spec['label'],
                    'delete': is_delete,
                    'has_value': bool(choices) and not is_delete,
                    'choices': list(choices),
                })
            ctx['bulk_action_defs'] = defs
        return ctx

    def post(self, request, *args, **kwargs):
        key = request.POST.get('bulk_action')
        spec = self.bulk_actions.get(key)
        if not spec:
            messages.error(request, 'Unknown bulk action.')
            return redirect(request.get_full_path())

        selected_ids = id_list(
            request.POST.getlist('selected'), 'selected', max_items=1000,
        )
        queryset = writable_queryset(
            self.get_queryset(), request.user, self.department_field
        ).filter(pk__in=selected_ids)
        if not queryset.exists():
            messages.warning(request, 'No records were selected.')
            return redirect(request.get_full_path())

        if spec.get('delete'):
            deleted = queryset.count()
            queryset.delete()
            plural = '' if deleted == 1 else 's'
            messages.success(request, f'Deleted {deleted} record{plural}.')
            return redirect(request.get_full_path())

        field = spec['field']
        choices = spec.get('choices', [])
        if callable(choices):
            choices = choices()
        allowed = {str(value) for value, _ in choices}
        value = text(
            request.POST.get('bulk_value', ''), 'bulk_value', 100,
            allow_blank=True, strip=True,
        )
        if value not in allowed:
            messages.error(request, 'That value is not allowed for this action.')
            return redirect(request.get_full_path())

        updated = queryset.update(**{field: value})
        plural = '' if updated == 1 else 's'
        messages.success(request, f'Updated {updated} record{plural}.')
        return redirect(request.get_full_path())
