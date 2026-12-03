from django import forms
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from django.contrib.auth.forms import UserCreationForm
from django.db.models import Q

from .models import Organization, OrganizationMember, User
from .tenancy import sync_user_organization_membership


admin.site.site_header = 'GRC Nexus — Platform Admin (Django Base)'
admin.site.site_title = 'GRC Nexus Platform Admin'
admin.site.index_title = 'Organization & Organization Admin Provisioning'


class _PlatformOrgAdminMemberInline(admin.TabularInline):
    model = OrganizationMember
    extra = 1
    fields = ('user', 'role_in_org', 'invited_by')
    readonly_fields = ('invited_by',)
    fk_name = 'organization'

    def get_queryset(self, request):
        return super().get_queryset(request).filter(role_in_org=User.ROLE_ORG_ADMIN)

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if db_field.name == 'user':
            kwargs['queryset'] = User.objects.filter(
                role=User.ROLE_ORG_ADMIN, is_superuser=False,
            ).order_by('username')
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def formfield_for_choice_field(self, db_field, request, **kwargs):
        if db_field.name == 'role_in_org':
            kwargs['choices'] = [(User.ROLE_ORG_ADMIN, 'Organization Admin')]
        return super().formfield_for_choice_field(db_field, request, **kwargs)


@admin.register(Organization)
class OrganizationAdmin(admin.ModelAdmin):
    """Superadmin manages only tenant Organizations and assigns their Org Admins."""

    list_display = ('name', 'industry', 'status', 'contact_email', 'created_at')
    list_filter = ('status',)
    search_fields = ('name', 'industry', 'contact_email')
    fields = ('name', 'industry', 'status', 'contact_email', 'assigned_frameworks', 'notes')
    filter_horizontal = ('assigned_frameworks',)
    inlines = [_PlatformOrgAdminMemberInline]

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        obj.get_default_department()

    def save_formset(self, request, form, formset, change):
        instances = formset.save(commit=False)
        for obj in formset.deleted_objects:
            obj.delete()
        org = form.instance
        default_dept = org.get_default_department()
        for inst in instances:
            inst.organization = org
            inst.role_in_org = User.ROLE_ORG_ADMIN
            inst.invited_by = request.user
            inst.save()
            if inst.user_id:
                u = inst.user
                u.role = User.ROLE_ORG_ADMIN
                u.is_hod = True
                u.is_staff = False
                u.is_superuser = False
                if not u.department_id or getattr(u.department, 'organization_id', None) != org.pk:
                    u.department = default_dept
                u.save(update_fields=['role', 'is_hod', 'is_staff', 'is_superuser', 'department'])
        formset.save_m2m()


@admin.register(OrganizationMember)
class OrganizationMemberAdmin(admin.ModelAdmin):
    """Allow Superadmin to view/add Organization Admin links to Organizations."""

    list_display = ('organization', 'user', 'role_in_org', 'created_at')
    list_filter = ('organization',)
    search_fields = ('organization__name', 'user__username', 'user__email')
    fields = ('organization', 'user', 'role_in_org')

    def get_queryset(self, request):
        return super().get_queryset(request).filter(role_in_org=User.ROLE_ORG_ADMIN)

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if db_field.name == 'user':
            kwargs['queryset'] = User.objects.filter(
                role=User.ROLE_ORG_ADMIN, is_superuser=False,
            ).order_by('username')
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def formfield_for_choice_field(self, db_field, request, **kwargs):
        if db_field.name == 'role_in_org':
            kwargs['choices'] = [(User.ROLE_ORG_ADMIN, 'Organization Admin')]
        return super().formfield_for_choice_field(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        obj.role_in_org = User.ROLE_ORG_ADMIN
        obj.invited_by = request.user
        super().save_model(request, obj, form, change)
        if obj.user_id and obj.organization_id:
            default_dept = obj.organization.get_default_department()
            u = obj.user
            u.role = User.ROLE_ORG_ADMIN
            u.is_hod = True
            u.is_staff = False
            u.is_superuser = False
            u.department = default_dept
            u.save(update_fields=['role', 'is_hod', 'is_staff', 'is_superuser', 'department'])


class _PlatformUserAddForm(UserCreationForm):
    organization = forms.ModelChoiceField(
        queryset=Organization.objects.all().order_by('name'),
        required=True,
        help_text='Organization this Organization Admin will administer.',
    )

    class Meta:
        model = User
        fields = ('username', 'email', 'first_name', 'last_name')


class _PlatformUserChangeForm(forms.ModelForm):
    organization = forms.ModelChoiceField(
        queryset=Organization.objects.all().order_by('name'),
        required=False,
        help_text='Assigned Organization (for Organization Admin accounts).',
    )

    class Meta:
        model = User
        fields = (
            'username', 'email', 'first_name', 'last_name',
            'account_status', 'is_active', 'must_change_password',
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        inst = getattr(self, 'instance', None)
        if inst and inst.pk:
            mem = inst.organization_memberships.select_related('organization').first()
            if mem is not None:
                self.fields['organization'].initial = mem.organization_id
            elif getattr(inst, 'department_id', None) and getattr(inst.department, 'organization_id', None):
                self.fields['organization'].initial = inst.department.organization_id


@admin.register(User)
class CustomUserAdmin(UserAdmin):
    """Superadmin manages ONLY Organization Admin accounts (and self) in Django Base."""

    add_form = _PlatformUserAddForm
    form = _PlatformUserChangeForm
    list_display = (
        'username', 'email', 'role', 'assigned_org_name',
        'account_status', 'is_active',
    )
    list_filter = ('role', 'account_status', 'is_active')
    search_fields = ('username', 'email', 'first_name', 'last_name')
    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': (
                'organization', 'username', 'email',
                'first_name', 'last_name', 'password1', 'password2',
            ),
        }),
    )
    fieldsets = (
        ('Account', {
            'fields': ('username', 'password', 'email', 'first_name', 'last_name'),
        }),
        ('Organization Admin Assignment', {
            'fields': ('organization', 'account_status', 'is_active', 'must_change_password'),
        }),
    )

    @admin.display(description='Organization')
    def assigned_org_name(self, obj):
        if obj.is_superadmin:
            return 'Platform Root'
        mem = obj.organization_memberships.select_related('organization').first()
        if mem:
            return mem.organization.name
        dept = getattr(obj, 'department', None)
        if dept and getattr(dept, 'organization', None):
            return dept.organization.name
        return '—'

    def get_queryset(self, request):
        return (
            super()
            .get_queryset(request)
            .filter(Q(role=User.ROLE_ORG_ADMIN) | Q(is_superuser=True) | Q(role=User.ROLE_SUPERADMIN))
            .select_related('department__organization')
            .prefetch_related('organization_memberships__organization')
        )

    def save_model(self, request, obj, form, change):
        org = form.cleaned_data.get('organization') if hasattr(form, 'cleaned_data') else None
        if not change or (not obj.is_superuser and obj.role != User.ROLE_SUPERADMIN):
            obj.role = User.ROLE_ORG_ADMIN
            obj.is_superuser = False
            obj.is_staff = False
            obj.is_hod = True
            if not change:
                obj.account_status = 'active'
                obj.must_change_password = True
        if org is not None and not obj.is_superadmin:
            obj.department = org.get_default_department()
        super().save_model(request, obj, form, change)
        if org is not None and not obj.is_superadmin:
            sync_user_organization_membership(obj, org=org, invited_by=request.user)
