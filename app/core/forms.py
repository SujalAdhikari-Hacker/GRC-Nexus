from django import forms
from django.contrib.auth.forms import UserCreationForm

from .models import Department, User
from .tenancy import (
    organization_departments_queryset,
    resolve_user_active_organization,
    sync_user_organization_membership,
)


def _scope_department_field(field, active_org):
    if active_org is not None:
        field.queryset = organization_departments_queryset(active_org).order_by('name')
    else:
        field.queryset = field.queryset.select_related('organization').order_by('organization__name', 'name')


class CustomUserCreationForm(UserCreationForm):
    class Meta:
        model = User
        fields = (
            'username', 'email', 'first_name', 'last_name',
            'role', 'account_status', 'department',
        )

    def __init__(self, *args, user=None, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._actor = user
        self._organization = resolve_user_active_organization(user, organization=organization)
        if 'role' in self.fields:
            self.fields['role'].choices = [
                (User.ROLE_COMPLIANCE_OFFICER, 'Compliance Officer'),
                (User.ROLE_ORG_ADMIN, 'Organization Admin'),
                (User.ROLE_LEAD_AUDITOR, 'Lead Auditor'),
                (User.ROLE_AUDIT_ASSISTANT, 'Audit Assistant'),
            ]
        if 'department' in self.fields:
            _scope_department_field(self.fields['department'], self._organization)
            if self._organization is not None and not self.initial.get('department'):
                self.fields['department'].initial = self._organization.get_default_department().pk

    def save(self, commit=True):
        obj = super().save(commit=False)
        if self._organization is not None and not obj.department_id and not obj.is_superadmin:
            obj.department = self._organization.get_default_department()
        if commit:
            obj.save()
            sync_user_organization_membership(
                obj, org=self._organization, invited_by=self._actor,
            )
        return obj


class CustomUserChangeForm(forms.ModelForm):
    class Meta:
        model = User
        fields = (
            'username', 'email', 'first_name', 'last_name',
            'role', 'account_status', 'department', 'is_active',
        )

    def __init__(self, *args, user=None, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._actor = user
        self._organization = resolve_user_active_organization(user, organization=organization)
        self._has_other_orgs = bool(
            getattr(self.instance, 'pk', None)
            and self._organization is not None
            and self.instance.organization_memberships.exclude(
                organization=self._organization
            ).exists()
        )
        if 'role' in self.fields:
            self.fields['role'].choices = [
                (User.ROLE_COMPLIANCE_OFFICER, 'Compliance Officer'),
                (User.ROLE_ORG_ADMIN, 'Organization Admin'),
                (User.ROLE_LEAD_AUDITOR, 'Lead Auditor'),
                (User.ROLE_AUDIT_ASSISTANT, 'Audit Assistant'),
            ]
            if self._has_other_orgs:
                self.fields['role'].disabled = True
        if 'department' in self.fields:
            _scope_department_field(self.fields['department'], self._organization)
            if self._has_other_orgs:
                self.fields['department'].disabled = True
        if self._has_other_orgs:
            for fname in ('is_active', 'account_status'):
                if fname in self.fields:
                    self.fields[fname].disabled = True

    def clean_role(self):
        role = self.cleaned_data.get('role')
        if (
            self._has_other_orgs
            and role in (User.ROLE_COMPLIANCE_OFFICER, User.ROLE_ORG_ADMIN)
        ):
            raise forms.ValidationError(
                'Cannot change a multi-organization user to a single-organization role.'
            )
        return role

    def clean(self):
        cleaned = super().clean()
        if self._has_other_orgs:
            for fname in ('role', 'is_active', 'account_status', 'department'):
                if fname in self.changed_data:
                    raise forms.ValidationError(
                        'Cannot modify global role, status, or department of a user shared with another organization.'
                    )
        return cleaned

    def save(self, commit=True):
        obj = super().save(commit=False)
        if commit:
            obj.save()
            sync_user_organization_membership(
                obj, org=self._organization, invited_by=self._actor,
            )
        return obj


class DepartmentForm(forms.ModelForm):
    class Meta:
        model = Department
        fields = ('name', 'parent', 'has_org_read_oversight')

    def __init__(self, *args, user=None, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._organization = resolve_user_active_organization(user, organization=organization)
        if 'parent' in self.fields and self._organization is not None:
            qs = organization_departments_queryset(self._organization)
            if getattr(self.instance, 'pk', None):
                qs = qs.exclude(pk=self.instance.pk)
            self.fields['parent'].queryset = qs
