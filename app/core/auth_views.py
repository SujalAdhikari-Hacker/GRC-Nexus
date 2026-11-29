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
    request.user.revoke_sessions()
    auth.logout(request)
    return redirect(f"{reverse(settings.LOGIN_URL)}?signed_out_all=1")


@login_required
@require_POST
def revoke_user_sessions(request, pk):
    """Superuser-only: immediately revoke all active sessions for a user."""
    if not request.user.is_superuser:
        raise PermissionDenied('Only superadmins can revoke another user\'s sessions.')
    target = get_object_or_404(real_users(), pk=pk)
    target.revoke_sessions()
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
    """Superuser-only: set a new password for an existing user in-app."""
    if not request.user.is_superuser:
        raise PermissionDenied('Only superadmins can reset another user\'s password.')
    target = get_object_or_404(real_users(), pk=pk)
    pw_form = SetPasswordForm(target, request.POST)
    if pw_form.is_valid():
        pw_form.save()
        if request.POST.get('must_change_password'):
            target.must_change_password = True
            target.save(update_fields=['must_change_password'])
        if target.pk == request.user.pk:
            auth.update_session_auth_hash(request, target)
        else:
            target.revoke_sessions()
        messages.success(request, f'Password reset for {target.username}.')
        return redirect('core:user_update', pk=target.pk)

    from .forms import CustomUserChangeForm

    messages.error(request, 'Could not reset password. Please fix the errors below.')
    return render(request, 'core/user_form.html', {
        'form': CustomUserChangeForm(instance=target),
        'edited_user': target,
        'password_form': pw_form,
    })
