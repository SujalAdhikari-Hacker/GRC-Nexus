"""Organization-Admin-only per-organization email delivery configuration."""
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.validators import validate_email
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views import View

from .email_config import describe, send_test_message
from .mixins import OrgAdminOnlyMixin
from .settings_forms import EmailSettingsForm
from .settings_model import EmailSettings
from .tenancy import resolve_user_active_organization


def _require_active_org(request):
    org = resolve_user_active_organization(
        request.user, organization=getattr(request, 'organization', None)
    )
    if org is None:
        raise PermissionDenied('Active organization is required.')
    return org


class EmailSettingsView(OrgAdminOnlyMixin, View):
    """Configure the active organization's SMTP relay."""

    template_name = 'core/email_settings.html'

    def _context(self, form, org):
        cfg = EmailSettings.get_solo(organization=org)
        return {
            'form': form,
            'cfg': cfg,
            'status': describe(organization=org),
            'has_password': bool(cfg.password_encrypted),
        }

    def get(self, request):
        org = _require_active_org(request)
        cfg = EmailSettings.get_solo(organization=org)
        form = EmailSettingsForm(instance=cfg)
        return render(request, self.template_name, self._context(form, org))

    def post(self, request):
        org = _require_active_org(request)
        cfg = EmailSettings.get_solo(organization=org)
        form = EmailSettingsForm(request.POST, instance=cfg)
        if form.is_valid():
            obj = form.save(commit=False)
            obj.organization = org
            password = form.cleaned_data.get('password')
            if password:
                obj.set_password(password)
            obj.updated_by = request.user
            obj.save()
            messages.success(request, 'Email delivery settings saved.')
            return redirect(reverse('core:email_settings'))

        messages.error(request, 'Please fix the errors below.')
        return render(request, self.template_name, self._context(form, org))


class SendSMTPTestView(OrgAdminOnlyMixin, View):
    """Send a test message through the active organization's SMTP configuration."""

    def post(self, request):
        org = _require_active_org(request)
        recipient = (request.POST.get('recipient') or request.user.email or '').strip()
        try:
            validate_email(recipient)
        except ValidationError:
            messages.error(request, 'Enter a valid recipient email address.')
            return redirect(reverse('core:email_settings'))

        cfg = EmailSettings.get_solo(organization=org)
        if not (cfg.is_enabled and cfg.host):
            messages.error(
                request,
                'Enable SMTP delivery and save the settings before sending a test.',
            )
            return redirect(reverse('core:email_settings'))

        delivered = send_test_message(recipient, organization=org)
        if delivered:
            messages.success(request, f'Test email sent to {recipient}.')
        else:
            messages.error(
                request,
                'The test email could not be sent. Check the server log for the '
                'SMTP error, then verify the host, port, security mode and '
                'credentials.',
            )
        return redirect(reverse('core:email_settings'))
