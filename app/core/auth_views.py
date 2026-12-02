"""Authentication views that add product-level security behaviour."""
from django import forms
from django.conf import settings
from django.contrib import auth, messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import PasswordChangeForm, SetPasswordForm
from django.contrib.auth.views import PasswordChangeView
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse, reverse_lazy
from django.views.decorators.http import require_POST

from .models import real_users


class NoReusePasswordChangeForm(PasswordChangeForm):
    """Reject setting the new password to the account's current password."""

    def clean_new_password1(self):
        new_password = self.cleaned_data.get('new_password1')
        if new_password and self.user.check_password(new_password):
            raise forms.ValidationError(
                'Your new password cannot be the same as your current password.',
                code='password_reused',
            )
        return new_password


class SecurePasswordChangeView(PasswordChangeView):
    """Clear the forced-rotation flag once the new password is accepted."""

    form_class = NoReusePasswordChangeForm
    success_url = reverse_lazy('core:settings')

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['forced_rotation'] = bool(
            getattr(self.request.user, 'must_change_password', False)
        )
        return ctx

    def form_valid(self, form):
        response = super().form_valid(form)
        user = self.request.user
        if getattr(user, 'must_change_password', False):
            user.must_change_password = False
            user.save(update_fields=['must_change_password'])
        messages.success(self.request, 'Your password has been changed.')
        return response


@login_required
@require_POST
def sign_out_all_devices(request):
    """Revoke every active session belonging to the signed-in user."""
    from .audit_log import record_audit_event

    actor = request.user
    actor.revoke_sessions()
    record_audit_event(
        action='sessions_revoked',
        actor=actor,
        app_label='auth',
        model_name='session',
        model_label='Authentication',
        object_id=str(actor.pk),
        object_repr=actor.username,
        record_department=getattr(getattr(actor, 'department', None), 'name', '') or '',
        summary=f'{actor.username} signed out all devices and rotated session nonce.',
        request=request,
    )
    auth.logout(request)
    return redirect(f"{reverse(settings.LOGIN_URL)}?signed_out_all=1")


def _require_org_or_superadmin(request):
    from .tenancy import resolve_user_active_organization

    user = request.user
    if getattr(user, 'is_superadmin', False):
        return getattr(request, 'organization', None)
    if getattr(user, 'is_org_admin', False):
        org = resolve_user_active_organization(user, organization=getattr(request, 'organization', None))
        if org is not None:
            return org
    raise PermissionDenied('Only Superadmins or Organization Admins can perform this action.')


def _scoped_target_users(request, active_org=None):
    from .models import User
    from .tenancy import organization_users_queryset

    org = active_org if active_org is not None else getattr(request, 'organization', None)
    qs = real_users()
    if org is not None:
        qs = organization_users_queryset(org, qs)
    if not getattr(request.user, 'is_superadmin', False):
        qs = qs.filter(is_superuser=False).exclude(
            role__in=(User.ROLE_SUPERADMIN, User.ROLE_LEAD_AUDITOR, User.ROLE_AUDIT_ASSISTANT)
        )
    return qs


@login_required
@require_POST
def revoke_user_sessions(request, pk):
    """Superadmin or Organization Admin: revoke all active sessions for a managed user."""
    active_org = _require_org_or_superadmin(request)
    from .audit_log import record_audit_event

    target = get_object_or_404(_scoped_target_users(request, active_org), pk=pk)
    target.revoke_sessions()
    record_audit_event(
        action='sessions_revoked',
        actor=request.user,
        app_label='core',
        model_name='user',
        model_label='User',
        object_id=str(target.pk),
        object_repr=target.username,
        record_department=getattr(getattr(target, 'department', None), 'name', '') or '',
        summary=f'{request.user.username} revoked all active sessions for {target.username}.',
        request=request,
    )
    if target.pk == request.user.pk:
        auth.logout(request)
        return redirect(f"{reverse(settings.LOGIN_URL)}?signed_out_all=1")
    messages.success(
        request,
        f'All active sessions for {target.username} have been revoked.',
    )
    return redirect('core:users_list')


@login_required
@require_POST
def user_reset_password(request, pk):
    """Superadmin or Organization Admin: set a new password for a managed user."""
    active_org = _require_org_or_superadmin(request)
    from .audit_log import record_audit_event

    target = get_object_or_404(_scoped_target_users(request, active_org), pk=pk)
    pw_form = SetPasswordForm(target, request.POST)
    if pw_form.is_valid():
        pw_form.save()
        changes = [{'field': 'password', 'label': 'Password', 'old': '[REDACTED]', 'new': '[REDACTED]'}]
        if request.POST.get('must_change_password'):
            target.must_change_password = True
            target.save(update_fields=['must_change_password'])
            changes.append({'field': 'must_change_password', 'label': 'Must change password', 'old': 'No', 'new': 'Yes'})
        if target.pk == request.user.pk:
            auth.update_session_auth_hash(request, target)
        else:
            target.revoke_sessions()
        record_audit_event(
            action='password_reset',
            actor=request.user,
            app_label='core',
            model_name='user',
            model_label='User',
            object_id=str(target.pk),
            object_repr=target.username,
            record_department=getattr(getattr(target, 'department', None), 'name', '') or '',
            changes=changes,
            summary=f'{request.user.username} reset password for {target.username}.',
            request=request,
        )
        messages.success(request, f'Password reset for {target.username}.')
        return redirect('core:user_update', pk=target.pk)

    from .forms import CustomUserChangeForm

    messages.error(request, 'Could not reset password. Please fix the errors below.')
    return render(request, 'core/user_form.html', {
        'form': CustomUserChangeForm(
            instance=target,
            user=request.user,
            organization=getattr(request, 'organization', None),
        ),
        'edited_user': target,
        'password_form': pw_form,
    })


@login_required
@require_POST
def user_remove_mfa(request, pk):
    """Superadmin or Organization Admin: remove 2FA for a managed user."""
    active_org = _require_org_or_superadmin(request)
    from django.utils.http import url_has_allowed_host_and_scheme
    from .audit_log import record_audit_event
    from .models import UserMFA

    target = get_object_or_404(_scoped_target_users(request, active_org), pk=pk)
    deleted_count, _ = UserMFA.objects.filter(user=target).delete()
    if deleted_count:
        if target.pk == request.user.pk:
            request.session['mfa_verified'] = True
        else:
            target.revoke_sessions()
        record_audit_event(
            action='deleted',
            actor=request.user,
            app_label='core',
            model_name='usermfa',
            model_label='Two-Factor Auth',
            object_id=str(target.pk),
            object_repr=target.username,
            record_department=getattr(getattr(target, 'department', None), 'name', '') or '',
            summary=f'{request.user.username} removed two-factor authentication for {target.username}.',
            request=request,
        )
        messages.success(
            request,
            f'Two-factor authentication has been removed for {target.username}.',
        )
    else:
        messages.info(request, f'{target.username} does not have two-factor authentication enabled.')

    next_url = (request.POST.get('next') or '').strip()
    if next_url and url_has_allowed_host_and_scheme(
        next_url,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return redirect(next_url)
    return redirect('core:users_list')
