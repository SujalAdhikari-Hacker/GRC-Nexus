"""Superadmin views for GitHub Release update checking and prompt dismissal."""
from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST
from django.views.generic import TemplateView

from .audit_log import record_audit_event
from .mixins import OrgAdminOnlyMixin
from .settings_model import UserPreference
from .updates import check_github_release, get_cached_release_status, normalize_version


def _safe_next_url(request, fallback: str) -> str:
    candidate = (request.POST.get('next') or request.GET.get('next') or '').strip()
    if candidate and url_has_allowed_host_and_scheme(
        candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return candidate
    return fallback


class SystemUpdatesView(OrgAdminOnlyMixin, TemplateView):
    """Show installed GRC Nexus version, GitHub Releases status, and upgrade instructions."""

    template_name = 'core/system_updates.html'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        pref = UserPreference.get_for(self.request.user)
        status = get_cached_release_status(auto_fetch=True)
        ctx.update({
            'github_repo': getattr(settings, 'GITHUB_REPO', 'SujalAdhikari-Hacker/GRC-Nexus'),
            'release_status': status,
            'dismissed_version': getattr(pref, 'dismissed_update_version', '') if pref else '',
        })
        return ctx


@login_required
@require_POST
def check_updates_now(request):
    """Force an immediate GitHub Releases check (Organization Admin only)."""
    if not getattr(request.user, 'is_org_admin', False):
        raise PermissionDenied('Only Organization Admins may check for platform updates.')

    result = check_github_release(force=True)
    status = result.get('status')
    if status == 'update_available':
        # Re-open banner if a manual check discovers a newer release than dismissed.
        pref = UserPreference.get_for(request.user)
        if pref and pref.dismissed_update_version == result.get('latest_version'):
            pref.dismissed_update_version = ''
            pref.save(update_fields=['dismissed_update_version'])
        messages.warning(
            request,
            f'Update available: GRC Nexus v{result["latest_version"]} '
            f'(currently running v{result["current_version"]}).',
        )
    elif status == 'up_to_date':
        messages.success(
            request,
            f'GRC Nexus is up to date on v{result["current_version"]} '
            f'(latest release: v{result["latest_version"]}).',
        )
    elif status == 'no_releases':
        messages.info(
            request,
            f'Connected to GitHub ({getattr(settings, "GITHUB_REPO", "")}). '
            'No published releases found yet; running v' + result.get('current_version', '') + '.',
        )
    else:
        messages.error(
            request,
            f'Update check could not complete: {result.get("error") or "Unknown error."}',
        )

    return redirect(_safe_next_url(request, reverse('core:system_updates')))


@login_required
@require_POST
def dismiss_update_prompt(request):
    """Dismiss the release banner for a specific version until a newer release ships."""
    if not getattr(request.user, 'is_org_admin', False):
        raise PermissionDenied('Only Organization Admins may dismiss platform update prompts.')

    version = normalize_version(request.POST.get('version') or '')[:40]
    if version:
        pref = UserPreference.get_for(request.user)
        if pref is not None:
            pref.dismissed_update_version = version
            pref.save(update_fields=['dismissed_update_version'])
        record_audit_event(
            action='updated',
            actor=request.user,
            app_label='core',
            model_name='userpreference',
            model_label='Update Notification',
            object_id=str(getattr(pref, 'pk', '') or ''),
            object_repr=f'v{version}',
            summary=f'Superadmin deferred release prompt for v{version} until next release.',
            request=request,
        )
        messages.info(
            request,
            f'Update prompt for v{version} snoozed. You will be prompted automatically when a newer release ships.',
        )

    return redirect(_safe_next_url(request, reverse('core:platform_dashboard')))
