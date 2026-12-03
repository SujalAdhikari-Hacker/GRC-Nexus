from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.management import call_command
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from .middleware import session_timeouts_for_user
from .models import OrganisationProfile
from .settings_model import UserPreference
from .settings_forms import UserPreferenceForm
from .email_config import describe_for_user


@login_required
def settings_view(request):
    pref = UserPreference.get_for(request.user)
    form_error_lines = []

    if request.method == 'POST':
        form = UserPreferenceForm(request.POST, instance=pref)
        if form.is_valid():
            form.save()
            messages.success(request, 'Settings saved.')
            return redirect(reverse('core:settings'))
        else:
            messages.error(request, 'Please fix the errors below.')
            # Human-labelled per-field errors for the summary on the page
            # (form.errors is keyed by field *name*, not label).
            form_error_lines = [
                f"{form.fields[name].label}: {'; '.join(errs)}"
                for name, errs in form.errors.items()
                if name != '__all__'
            ]
    else:
        form = UserPreferenceForm(instance=pref)

    idle_secs, abs_secs = session_timeouts_for_user(request.user)
    from .tenancy import resolve_user_active_organization

    active_org = resolve_user_active_organization(
        request.user, organization=getattr(request, 'organization', None)
    )
    is_org_admin = bool(getattr(request.user, 'is_org_admin', False) and active_org is not None)
    ctx = {
        'form': form,
        'pref': pref,
        'form_error_lines': form_error_lines,
        'timezone_now': timezone.now(),
        'today_preview': timezone.localdate(),
        'user_timezone': timezone.get_current_timezone(),
        'server_timezone': timezone.get_default_timezone(),
        'email_status': describe_for_user(request.user, organization=active_org),
        'org_profile': OrganisationProfile.get(organization=active_org) if is_org_admin else None,
        'session_idle_minutes': idle_secs // 60,
        'session_absolute_hours': abs_secs // 3600,
    }
    return render(request, 'core/settings.html', ctx)


@login_required
@require_POST
def send_board_report_now(request):
    """Trigger immediate generation & email delivery of the active org executive board PDF pack."""
    from .tenancy import resolve_user_active_organization

    if not getattr(request.user, 'is_org_admin', False):
        raise PermissionDenied('Only Organization Admins can trigger board report delivery.')

    from core.management.commands.send_board_report import resolve_board_recipients

    active_org = resolve_user_active_organization(
        request.user, organization=getattr(request, 'organization', None)
    )
    if active_org is None:
        raise PermissionDenied('Active organization is required.')
    org = OrganisationProfile.get(organization=active_org)
    recipients = resolve_board_recipients(org)
    if not recipients:
        messages.error(
            request,
            'No board report recipients configured. Add an executive sponsor, board recipient, or superadmin email first.',
        )
        return redirect(reverse('core:settings'))

    call_command('send_board_report', force=True, org_id=active_org.pk)
    messages.success(
        request,
        f'Board report PDF pack sent to {len(recipients)} recipient(s).',
    )
    return redirect(reverse('core:settings'))


@login_required
@require_POST
def send_test_email(request):
    """Email the signed-in user a sample digest so they can verify delivery."""
    from .emails import email_for, send_digest_email

    address = email_for(request.user)
    if not address:
        messages.error(request, 'Add an email address to your account first.')
        return redirect(reverse('core:settings'))

    sample = [
        {
            'title': 'Example — "Phishing on Finance" breached its appetite',
            'meta': 'Escalation · sample message',
            'url': '/risks/',
            'severity': 'danger',
        },
        {
            'title': 'Example — "CTL-ACC-001" is due for testing',
            'meta': 'Escalation · sample message',
            'url': '/notifications/',
            'severity': 'warning',
        },
    ]
    delivered = send_digest_email(
        request.user, sample, overdue_count=1, window_label='today (test message)',
    )
    if delivered:
        messages.success(request, f'Test email sent to {address}.')
    else:
        messages.error(
            request,
            'Could not send the test email — check the server log for details.',
        )
    return redirect(reverse('core:settings'))


@login_required
@require_POST
def set_theme_preference(request):
    """Persist the signed-in user's theme selection from the topbar toggle."""
    theme = (request.POST.get('theme') or '').strip().lower()
    if theme not in ('light', 'dark', 'system'):
        return JsonResponse({'error': 'Invalid theme'}, status=400)
    pref = UserPreference.get_for(request.user)
    pref.theme = theme
    pref.save(update_fields=['theme', 'updated_at'])
    return JsonResponse({'ok': True, 'theme': pref.theme})
