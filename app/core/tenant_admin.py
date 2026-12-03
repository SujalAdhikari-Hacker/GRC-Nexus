"""Tenant-isolated Django Admin site (Organization Django Base) at ``/org-admin/db/``.

Gives each Organization Admin a dedicated Django Admin database management
interface locked strictly to their assigned organization's administration and
catalog tables (``User``, ``Department``, ``OrganisationProfile``, ``Vendor``,
``AssetCategory``, ``RiskCategory``, and ``PolicyCategory``):

* Organization 1's admin sees/edits ONLY Organization 1's Vendors (e.g. AWS,
  Oracle), Users, Departments, Organization Profile, and Categories.
* Organization 2's admin sees/edits ONLY Organization 2's Vendors (e.g. MS
  Office, Meta), Users, Departments, Organization Profile, and Categories.
* Operational workflow records (Assets, Risks, Policies, Controls, Incidents,
  Audits, Findings, Evidence, Tickets, Compliance Assessments) remain governed
  by their application state machines rather than raw Django Admin tables.
* Global ``/admin/`` remains strictly restricted to Platform Superadmins
  (``is_staff=True`` & ``is_superuser=True``), while ``ORG_ADMIN`` keeps
  ``is_staff=False`` so it is always rejected from ``/admin/``.
"""
from __future__ import annotations

from functools import update_wrapper

from django import forms
from django.contrib import admin
from django.contrib.auth.forms import AdminPasswordChangeForm, UserCreationForm
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from simple_history.admin import SimpleHistoryAdmin

from assets.models import AssetCategory
from core.models import Department, OrganisationProfile, User
from core.tenancy import (
    org_scoped_category_queryset,
    organization_departments_queryset,
    organization_user_ids,
    organization_users_queryset,
    resolve_object_organization,
    resolve_user_active_organization,
    sync_user_organization_membership,
    user_can_access_organization,
)
from policies.models import PolicyCategory
from risks.models import RiskCategory
from vendors.models import Vendor


def _tenant_org_for_request(request):
    user = getattr(request, 'user', None)
    if user is None or not getattr(user, 'is_authenticated', False) or not getattr(user, 'is_active', False):
        return None
    if getattr(user, 'is_superadmin', False) or not getattr(user, 'is_org_admin', False):
        return None
    org = resolve_user_active_organization(user, organization=getattr(request, 'organization', None))
    if org is not None and user_can_access_organization(user, org):
        return org
    return None


class TenantAdminSite(admin.AdminSite):
    """Per-organization Django Admin site."""

    site_header = 'Organization GRC Base'
    site_title = 'Organization Admin'
    index_title = 'Organization Database & Catalog Administration'

    def has_permission(self, request):
        return _tenant_org_for_request(request) is not None

    def admin_view(self, view, cacheable=False):
        def inner(request, *args, **kwargs):
            if request.user.is_authenticated and not self.has_permission(request):
                raise PermissionDenied(
                    'Only Organization Admins can access the Organization Django Base.'
                )
            return super(TenantAdminSite, self).admin_view(view, cacheable=cacheable)(
                request, *args, **kwargs
            )

        return update_wrapper(inner, view)

    def each_context(self, request):
        ctx = super().each_context(request)
        org = _tenant_org_for_request(request)
        if org is not None:
            ctx['site_header'] = f'{org.name} — Organization Django Base'
            ctx['site_title'] = f'{org.name} Admin'
            ctx['index_title'] = f'Tenant Catalog & Records ({org.name})'
        return ctx


tenant_admin_site = TenantAdminSite(name='tenant_admin')


class _TenantModelAdminMixin:
    """Strict tenant row, form-dropdown, and permission isolation for every registered model."""

    parent_org_path: str | None = None
    is_category_model: bool = False

    def _org(self, request):
        return _tenant_org_for_request(request)

    def _object_belongs_to_org(self, request, obj, org, *, for_write: bool = False) -> bool:
        if org is None or obj is None:
            return False
        if isinstance(obj, User):
            if obj.pk not in organization_user_ids(org):
                return False
            if obj.is_superuser or obj.role == User.ROLE_SUPERADMIN:
                return False
            return True
        if self.is_category_model:
            if obj.organization_id == org.pk:
                return True
            if not for_write and obj.organization_id is None:
                return True
            return False
        obj_org = resolve_object_organization(obj)
        return obj_org is not None and obj_org.pk == org.pk

    def has_module_permission(self, request):
        return self._org(request) is not None

    def has_view_permission(self, request, obj=None):
        org = self._org(request)
        if org is None:
            return False
        if obj is not None:
            return self._object_belongs_to_org(request, obj, org, for_write=False)
        return True

    def has_add_permission(self, request):
        return self._org(request) is not None

    def has_change_permission(self, request, obj=None):
        org = self._org(request)
        if org is None:
            return False
        if obj is not None:
            return self._object_belongs_to_org(request, obj, org, for_write=True)
        return True

    def has_delete_permission(self, request, obj=None):
        org = self._org(request)
        if org is None:
            return False
        if obj is not None:
            return self._object_belongs_to_org(request, obj, org, for_write=True)
        return True

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        org = self._org(request)
        if org is None:
            return qs.none()
        if self.model is User:
            uqs = organization_users_queryset(org, qs)
            return uqs.filter(is_superuser=False).exclude(role=User.ROLE_SUPERADMIN)
        if self.is_category_model:
            return qs.filter(Q(organization=org) | Q(organization__isnull=True))
        if self.parent_org_path:
            return qs.filter(**{self.parent_org_path: org})
        if hasattr(self.model, 'organization_id'):
            return qs.filter(organization=org)
        if hasattr(self.model, 'owner_dept_id'):
            return qs.filter(owner_dept__organization=org)
        return qs.none()

    def get_exclude(self, request, obj=None):
        excluded = list(super().get_exclude(request, obj) or [])
        if hasattr(self.model, 'organization_id') and 'organization' not in excluded:
            excluded.append('organization')
        return excluded

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        org = self._org(request)
        rel = db_field.related_model
        if org is not None and rel is not None:
            if rel is Department:
                kwargs['queryset'] = organization_departments_queryset(org)
            elif rel is User:
                uqs = organization_users_queryset(org).filter(is_active=True)
                if db_field.name in ('approved_by', 'approver'):
                    uqs = uqs.filter(
                        Q(is_hod=True)
                        | Q(role__in=(User.ROLE_ORG_ADMIN, User.ROLE_LEAD_AUDITOR))
                    )
                kwargs['queryset'] = uqs.order_by('username')
            elif rel in (AssetCategory, RiskCategory, PolicyCategory):
                kwargs['queryset'] = org_scoped_category_queryset(rel, org)
            elif rel is Vendor:
                kwargs['queryset'] = Vendor.objects.filter(organization=org)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def formfield_for_manytomany(self, db_field, request, **kwargs):
        org = self._org(request)
        rel = db_field.related_model
        if org is not None and rel is not None:
            if rel is Department:
                kwargs['queryset'] = organization_departments_queryset(org)
            elif rel is Vendor:
                kwargs['queryset'] = Vendor.objects.filter(organization=org)
            elif rel.__name__ in ('Asset', 'Policy', 'Control', 'ComplianceAssessment'):
                kwargs['queryset'] = rel.objects.filter(owner_dept__organization=org)
            elif rel.__name__ == 'Framework' and org.assigned_frameworks.exists():
                kwargs['queryset'] = org.assigned_frameworks.all().order_by('name')
        return super().formfield_for_manytomany(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        org = self._org(request)
        if org is not None and hasattr(obj, 'organization_id'):
            obj.organization = org
        super().save_model(request, obj, form, change)


class _TenantUserAddForm(UserCreationForm):
    class Meta:
        model = User
        fields = ('username', 'email', 'first_name', 'last_name', 'role', 'account_status', 'department')


class _TenantUserChangeForm(forms.ModelForm):
    class Meta:
        model = User
        fields = (
            'username', 'email', 'first_name', 'last_name',
            'role', 'account_status', 'department', 'is_active', 'is_hod', 'must_change_password',
        )


@admin.register(User, site=tenant_admin_site)
class TenantUserAdmin(_TenantModelAdminMixin, admin.ModelAdmin):
    list_display = ('username', 'email', 'first_name', 'last_name', 'role', 'department', 'account_status', 'is_active')
    list_filter = ('role', 'account_status', 'is_active', 'department')
    search_fields = ('username', 'email', 'first_name', 'last_name')
    add_form = _TenantUserAddForm
    form = _TenantUserChangeForm
    change_password_form = AdminPasswordChangeForm

    def _is_shared_across_orgs(self, request, obj) -> bool:
        org = self._org(request)
        if org is None or obj is None or not getattr(obj, 'pk', None):
            return False
        return obj.organization_memberships.exclude(organization=org).exists()

    def has_change_permission(self, request, obj=None):
        if obj is not None and self._is_shared_across_orgs(request, obj):
            return False
        return super().has_change_permission(request, obj=obj)

    def has_delete_permission(self, request, obj=None):
        if obj is not None and self._is_shared_across_orgs(request, obj):
            return False
        return super().has_delete_permission(request, obj=obj)

    def get_form(self, request, obj=None, **kwargs):
        if obj is None:
            kwargs['form'] = self.add_form
        else:
            kwargs['form'] = self.form
        form_cls = super().get_form(request, obj, **kwargs)

        org = self._org(request)
        shared_across_orgs = bool(
            obj is not None and obj.pk and org is not None
            and obj.organization_memberships.exclude(organization=org).exists()
        )

        class _ScopedTenantUserForm(form_cls):
            def __init__(self, *fargs, **fkwargs):
                super().__init__(*fargs, **fkwargs)
                if 'role' in self.fields:
                    self.fields['role'].choices = [
                        (User.ROLE_COMPLIANCE_OFFICER, 'Compliance Officer'),
                        (User.ROLE_ORG_ADMIN, 'Organization Admin'),
                        (User.ROLE_LEAD_AUDITOR, 'Lead Auditor'),
                        (User.ROLE_AUDIT_ASSISTANT, 'Audit Assistant'),
                    ]
                    if shared_across_orgs:
                        self.fields['role'].disabled = True
                if org is not None and 'department' in self.fields:
                    self.fields['department'].queryset = organization_departments_queryset(org)
                    if not self.initial.get('department'):
                        self.fields['department'].initial = org.get_default_department().pk
                    if shared_across_orgs:
                        self.fields['department'].disabled = True
                if shared_across_orgs:
                    for fname in ('is_active', 'account_status'):
                        if fname in self.fields:
                            self.fields[fname].disabled = True

            def clean_role(self):
                role_val = self.cleaned_data.get('role')
                if (
                    self.instance.pk
                    and org is not None
                    and self.instance.organization_memberships.exclude(organization=org).exists()
                    and role_val in (User.ROLE_COMPLIANCE_OFFICER, User.ROLE_ORG_ADMIN)
                ):
                    raise forms.ValidationError(
                        'Cannot change a multi-organization auditor to a single-organization role.'
                    )
                return role_val

        return _ScopedTenantUserForm

    def save_model(self, request, obj, form, change):
        org = self._org(request)
        if obj.pk and org is not None and obj.organization_memberships.exclude(organization=org).exists():
            raise PermissionDenied('Cannot modify a user belonging to multiple organizations.')
        if org is not None and not obj.department_id:
            obj.department = org.get_default_department()
        allowed_roles = (
            User.ROLE_COMPLIANCE_OFFICER,
            User.ROLE_ORG_ADMIN,
            User.ROLE_LEAD_AUDITOR,
            User.ROLE_AUDIT_ASSISTANT,
        )
        if obj.role not in allowed_roles:
            obj.role = User.ROLE_COMPLIANCE_OFFICER
        if obj.role in (User.ROLE_ORG_ADMIN, User.ROLE_LEAD_AUDITOR):
            obj.is_hod = True
        obj.is_superuser = False
        obj.is_staff = False
        obj.save()
        if org is not None:
            sync_user_organization_membership(obj, org=org, invited_by=request.user)


@admin.register(Department, site=tenant_admin_site)
class TenantDepartmentAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('name', 'parent', 'has_org_read_oversight', 'created_at')
    search_fields = ('name',)


@admin.register(OrganisationProfile, site=tenant_admin_site)
class TenantOrganisationProfileAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('__str__', 'executive_sponsor', 'annual_revenue', 'annual_security_budget', 'updated_at')
    readonly_fields = ('updated_at', 'updated_by')


@admin.register(Vendor, site=tenant_admin_site)
class TenantVendorAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('vendor_id', 'name', 'service', 'tier', 'status', 'owner_dept', 'contract_renewal_date')
    list_filter = ('service', 'tier', 'status', 'owner_dept')
    search_fields = ('vendor_id', 'name', 'contact_name', 'contact_email')
    readonly_fields = ('vendor_id', 'created_at', 'updated_at')
    filter_horizontal = ('compliance_attestations', 'provides_assets')


@admin.register(AssetCategory, site=tenant_admin_site)
class TenantAssetCategoryAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    is_category_model = True
    list_display = ('name', 'organization', 'description')
    search_fields = ('name',)


@admin.register(RiskCategory, site=tenant_admin_site)
class TenantRiskCategoryAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    is_category_model = True
    list_display = ('name', 'organization', 'description')
    search_fields = ('name',)


@admin.register(PolicyCategory, site=tenant_admin_site)
class TenantPolicyCategoryAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    is_category_model = True
    list_display = ('name', 'organization', 'description')
    search_fields = ('name',)
