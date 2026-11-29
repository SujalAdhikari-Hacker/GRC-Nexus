from django import forms
from django.contrib.auth.forms import UserCreationForm

from .models import User, Department


class CustomUserCreationForm(UserCreationForm):
    class Meta:
        model = User
        fields = (
            'username', 'email', 'first_name', 'last_name',
            'role', 'account_status', 'department',
        )


class CustomUserChangeForm(forms.ModelForm):
    class Meta:
        model = User
        fields = (
            'username', 'email', 'first_name', 'last_name',
            'role', 'account_status', 'department', 'is_active',
        )


class DepartmentForm(forms.ModelForm):
    class Meta:
        model = Department
        fields = ('name', 'parent', 'has_org_read_oversight')
