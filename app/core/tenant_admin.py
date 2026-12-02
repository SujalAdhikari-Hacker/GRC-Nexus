"""Tenant-isolated Django Admin site (Organization Django Base) at ``/org-admin/db/``.

Gives each Organization Admin (or a Superadmin operating inside a specific
client organization) a full Django Admin database management interface locked
strictly to their active organization:

* Organization 1's admin sees/edits ONLY Organization 1's Vendors (e.g. AWS,
  Oracle), Users, Departments, Categories, Assets, Risks, Policies, Controls,
  Tickets, Incidents, KRIs, and Audits.
* Organization 2's admin sees/edits ONLY Organization 2's Vendors (e.g. MS
  Office, Meta), Users, Departments, Categories, etc.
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

from assets.models import Asset, AssetCategory
from audits.models import ActionItem, Audit, AuditFinding, ControlTest, EvidenceItem
from controls.models import Control, ControlEvidence, ControlFrameworkMapping
from core.models import Department, OrganisationProfile, User, real_users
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
from frameworks.models import ComplianceAssessment, ComplianceAssessmentItem
from incidents.models import Incident
from kris.models import KRI, KRIReading
from policies.models import Policy, PolicyCategory
from risks.models import Risk, RiskAppetite, RiskCategory, RiskException, RiskTreatment
from tickets.models import Ticket
from vendors.models import Vendor, VendorAssessment


def _tenant_org_for_request(request):
    user = getattr(request, 'user', None)
    if user is None or not getattr(user, 'is_authenticated', False) or not getattr(user, 'is_active', False):
        return None
    org = resolve_user_active_organization(user, organization=getattr(request, 'organization', None))
    if org is None:
        return None
    if getattr(user, 'is_superadmin', False):
        return org
    if getattr(user, 'is_org_admin', False) and user_can_access_organization(user, org):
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
                    'Only Organization Admins (or Superadmins inside an active client '
                    'organization) can access the Organization Django Base.'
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
            if not getattr(request.user, 'is_superadmin', False):
                if obj.is_superuser or obj.role in (
                    User.ROLE_SUPERADMIN,
                    User.ROLE_LEAD_AUDITOR,
                    User.ROLE_AUDIT_ASSISTANT,
                ):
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
            if not getattr(request.user, 'is_superadmin', False):
                uqs = uqs.filter(is_superuser=False).exclude(
                    role__in=(User.ROLE_SUPERADMIN, User.ROLE_LEAD_AUDITOR, User.ROLE_AUDIT_ASSISTANT)
                )
            return uqs
        if self.is_category_model:
            return qs.filter(Q(organization=org) | Q(organization__isnull=True))
        if self.parent_org_path:
            return qs.filter(**{self.parent_org_path: org})
        if hasattr(self.model, 'organization_id'):
            return qs.filter(organization=org)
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
                        | Q(role__in=(User.ROLE_ORG_ADMIN, User.ROLE_LEAD_AUDITOR, User.ROLE_SUPERADMIN))
                    )
                kwargs['queryset'] = uqs.order_by('username')
            elif rel in (AssetCategory, RiskCategory, PolicyCategory):
                kwargs['queryset'] = org_scoped_category_queryset(rel, org)
            elif rel in (Vendor, Asset, Risk, Policy, Control, Audit, KRI, AuditFinding):
                kwargs['queryset'] = rel.objects.filter(organization=org)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def formfield_for_manytomany(self, db_field, request, **kwargs):
        org = self._org(request)
        rel = db_field.related_model
        if org is not None and rel is not None:
            if rel is Department:
                kwargs['queryset'] = organization_departments_queryset(org)
            elif rel in (Vendor, Asset, Risk, Policy, Control):
                kwargs['queryset'] = rel.objects.filter(organization=org)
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

    def get_form(self, request, obj=None, **kwargs):
        if obj is None:
            kwargs['form'] = self.add_form
        else:
            kwargs['form'] = self.form
        form_cls = super().get_form(request, obj, **kwargs)

        org = self._org(request)
        is_super = getattr(request.user, 'is_superadmin', False)

        class _ScopedTenantUserForm(form_cls):
            def __init__(self, *fargs, **fkwargs):
                super().__init__(*fargs, **fkwargs)
                if 'role' in self.fields and not is_super:
                    self.fields['role'].choices = [
                        (User.ROLE_COMPLIANCE_OFFICER, 'Compliance Officer'),
                        (User.ROLE_ORG_ADMIN, 'Organization Admin'),
                    ]
                if org is not None and 'department' in self.fields:
                    self.fields['department'].queryset = organization_departments_queryset(org)
                    if not self.initial.get('department'):
                        self.fields['department'].initial = org.get_default_department().pk

        return _ScopedTenantUserForm

    def save_model(self, request, obj, form, change):
        org = self._org(request)
        if org is not None and not obj.department_id:
            obj.department = org.get_default_department()
        if not getattr(request.user, 'is_superadmin', False):
            if obj.role not in (User.ROLE_COMPLIANCE_OFFICER, User.ROLE_ORG_ADMIN):
                obj.role = User.ROLE_COMPLIANCE_OFFICER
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


@admin.register(VendorAssessment, site=tenant_admin_site)
class TenantVendorAssessmentAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    parent_org_path = 'vendor__organization'
    list_display = ('assessment_id', 'vendor', 'overall_score', 'overall_risk_rating', 'status', 'assessment_date')
    list_filter = ('status', 'overall_risk_rating')


@admin.register(AssetCategory, site=tenant_admin_site)
class TenantAssetCategoryAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    is_category_model = True
    list_display = ('name', 'organization', 'description')
    search_fields = ('name',)


@admin.register(Asset, site=tenant_admin_site)
class TenantAssetAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('asset_id', 'name', 'asset_type', 'vendor', 'environment', 'criticality', 'owner_dept', 'is_active')
    list_filter = ('asset_type', 'environment', 'criticality', 'is_active', 'owner_dept')
    search_fields = ('asset_id', 'name', 'hostname', 'ip_address')
    readonly_fields = ('asset_id', 'created_at', 'updated_at')


@admin.register(RiskCategory, site=tenant_admin_site)
class TenantRiskCategoryAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    is_category_model = True
    list_display = ('name', 'organization', 'description')
    search_fields = ('name',)


@admin.register(RiskAppetite, site=tenant_admin_site)
class TenantRiskAppetiteAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('__str__', 'appetite_level', 'max_inherent_score', 'max_residual_score', 'board_approved')


@admin.register(Risk, site=tenant_admin_site)
class TenantRiskAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('title', 'category', 'likelihood', 'impact', 'residual_score', 'status', 'owner_dept')
    list_filter = ('status', 'category', 'owner_dept')
    search_fields = ('title', 'description')


@admin.register(RiskTreatment, site=tenant_admin_site)
class TenantRiskTreatmentAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    parent_org_path = 'risk__organization'
    list_display = ('risk', 'strategy', 'status', 'owner_user', 'due_date', 'completed_date')


@admin.register(RiskException, site=tenant_admin_site)
class TenantRiskExceptionAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    parent_org_path = 'risk__organization'
    list_display = ('exception_id', 'risk', 'status', 'expiry_date')


@admin.register(PolicyCategory, site=tenant_admin_site)
class TenantPolicyCategoryAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    is_category_model = True
    list_display = ('name', 'organization', 'description')
    search_fields = ('name',)


@admin.register(Policy, site=tenant_admin_site)
class TenantPolicyAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('code', 'title', 'category', 'status', 'owner_dept', 'next_review_date')
    list_filter = ('status', 'category', 'owner_dept')
    search_fields = ('code', 'title')


@admin.register(Control, site=tenant_admin_site)
class TenantControlAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('code', 'name', 'control_type', 'status', 'effectiveness_rating', 'owner_dept')
    list_filter = ('control_type', 'status', 'effectiveness_rating', 'owner_dept')
    search_fields = ('code', 'name')


@admin.register(ControlEvidence, site=tenant_admin_site)
class TenantControlEvidenceAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    parent_org_path = 'control__organization'
    list_display = ('control', 'description', 'uploaded_by', 'uploaded_at')


@admin.register(ControlFrameworkMapping, site=tenant_admin_site)
class TenantControlFrameworkMappingAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    parent_org_path = 'control__organization'
    list_display = ('control', 'framework_control', 'relationship')


@admin.register(Incident, site=tenant_admin_site)
class TenantIncidentAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('reference', 'title', 'severity', 'status', 'owner_dept', 'detected_at')
    list_filter = ('severity', 'status', 'owner_dept')
    search_fields = ('reference', 'title')


@admin.register(KRI, site=tenant_admin_site)
class TenantKRIAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('name', 'category', 'kri_type', 'current_value', 'unit', 'owner_dept')
    list_filter = ('category', 'kri_type', 'owner_dept')


@admin.register(KRIReading, site=tenant_admin_site)
class TenantKRIReadingAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    parent_org_path = 'kri__organization'
    list_display = ('kri', 'reading_date', 'value', 'recorded_by')


@admin.register(Ticket, site=tenant_admin_site)
class TenantTicketAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('ticket_id', 'title', 'priority', 'status', 'owner_dept', 'assigned_to', 'due_date')
    list_filter = ('priority', 'status', 'owner_dept')
    search_fields = ('ticket_id', 'title')


@admin.register(Audit, site=tenant_admin_site)
class TenantAuditAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('name', 'audit_type', 'status', 'owner_dept', 'auditor_lead', 'start_date', 'end_date')
    list_filter = ('audit_type', 'status', 'owner_dept')


@admin.register(AuditFinding, site=tenant_admin_site)
class TenantAuditFindingAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('title', 'severity', 'status', 'audit', 'owner_dept', 'due_date')
    list_filter = ('severity', 'status', 'owner_dept')


@admin.register(EvidenceItem, site=tenant_admin_site)
class TenantEvidenceItemAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('title', 'audit', 'review_status', 'owner_dept', 'created_at')


@admin.register(ActionItem, site=tenant_admin_site)
class TenantActionItemAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('title', 'priority', 'status', 'owner_dept', 'due_date')


@admin.register(ComplianceAssessment, site=tenant_admin_site)
class TenantComplianceAssessmentAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    list_display = ('name', 'framework', 'status', 'owner_dept', 'assessment_date')


@admin.register(ComplianceAssessmentItem, site=tenant_admin_site)
class TenantComplianceAssessmentItemAdmin(_TenantModelAdminMixin, SimpleHistoryAdmin):
    parent_org_path = 'assessment__organization'
    list_display = ('assessment', 'framework_control', 'status')
