"""Security middleware: headers/CSP, CORS lockdown, rate limits, MFA and
forced password rotation.

The project deliberately avoids a dependency on django-csp and django-cors-
headers. The policies here are small, explicit and testable, and they fail
closed (no CORS headers unless an origin is explicitly configured).
"""
import logging
import secrets
import time
import uuid
from urllib.parse import quote

from django.conf import settings
from django.db import connection
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone

from .input_validation import InvalidInput, validate_request
from .rate_limit import check_request_limit, should_skip_rate_limit

logger = logging.getLogger(__name__)


class UserTimezoneMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            try:
                pref = getattr(request.user, 'preference', None)
                if pref and pref.timezone:
                    timezone.activate(pref.timezone)
            except Exception:
                pass
        return self.get_response(request)


class TenantMiddleware:
    """Resolve and enforce the active client Organization for every request.

    * ``COMPLIANCE_OFFICER`` is strictly locked to their single assigned org.
    * ``LEAD_AUDITOR`` and ``AUDIT_ASSISTANT`` may switch between orgs they own
      or belong to via ``session['active_organization_id']``.
    * ``SUPERADMIN`` may inspect any org (or stay in Global Mode when unset).
    * Any request supplying ``X-Organization-ID`` or ``?org=<id>`` outside the
      user's authorised organizations is rejected immediately with HTTP 403.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        from .tenancy import (
            get_accessible_organizations,
            get_default_organization_for_user,
            reset_current_organization,
            set_current_organization,
            user_can_access_organization,
        )

        request.organization = None
        request.accessible_organizations = []

        if request.path.startswith('/static/'):
            return self.get_response(request)

        user = getattr(request, 'user', None)
        if user is not None and getattr(user, 'is_authenticated', False):
            # Superadmins never hold an active tenant workspace context.
            if getattr(user, 'is_superadmin', False):
                request.session.pop('active_organization_id', None)
                request.organization = None
                token = set_current_organization(None)
                try:
                    return self.get_response(request)
                finally:
                    reset_current_organization(token)

            accessible = list(get_accessible_organizations(user))
            request.accessible_organizations = accessible

            # Explicit tenant override via header or querystring must be authorised.
            raw_override = (
                request.headers.get('X-Organization-ID')
                or request.GET.get('org')
                or ''
            ).strip()
            override_org = None
            if raw_override:
                if not user_can_access_organization(user, raw_override):
                    return render(
                        request,
                        '403.html',
                        {
                            'request_path': request.path,
                            'message': 'You are not authorised to access this client organization.',
                        },
                        status=403,
                    )
                if getattr(user, 'is_compliance_officer', False) or getattr(user, 'is_org_admin', False):
                    locked = get_default_organization_for_user(user)
                    if locked is not None and str(locked.pk) != raw_override:
                        return render(
                            request,
                            '403.html',
                            {
                                'request_path': request.path,
                                'message': 'Single-organization accounts cannot switch client organizations.',
                            },
                            status=403,
                        )
                from .models import Organization
                override_org = Organization.objects.filter(pk=int(raw_override)).first()

            if getattr(user, 'is_compliance_officer', False) or getattr(user, 'is_org_admin', False):
                request.organization = get_default_organization_for_user(user)
            elif override_org is not None and request.headers.get('X-Organization-ID'):
                request.organization = override_org
            else:
                sess_org_id = request.session.get('active_organization_id')
                if sess_org_id is not None:
                    active = next((o for o in accessible if o.pk == sess_org_id), None)
                    if active is None and getattr(user, 'is_superadmin', False):
                        from .models import Organization
                        active = Organization.objects.filter(pk=sess_org_id).first()
                    if active is not None:
                        request.organization = active
                    else:
                        request.session.pop('active_organization_id', None)

        token = set_current_organization(request.organization)
        try:
            return self.get_response(request)
        finally:
            reset_current_organization(token)


class WorkspaceGateMiddleware:
    """Enforce Layer 1 -> Layer 2 multi-tenant flow & strict Superadmin isolation.

    * ``SUPERADMIN`` may ONLY access Django Base (``/admin/``) and the stripped
      ``/platform/`` & ``/organizations/new/`` views to create Organizations and
      Organization Admins. Every client GRC module, ``/org-admin/db/``,
      ``/admin-ui/``, ``/portfolio/``, ``/ai/``, and ``/history/`` returns 403.
    * ``LEAD_AUDITOR`` and ``AUDIT_ASSISTANT`` must pick a client organization
      before opening client GRC views.
    * ``ORG_ADMIN`` and ``COMPLIANCE_OFFICER`` are locked to one organization.
    """

    _CLIENT_GRC_PREFIXES = (
        '/assets/',
        '/vendors/',
        '/policies/',
        '/risks/',
        '/controls/',
        '/frameworks/',
        '/vulnerabilities/',
        '/kris/',
        '/audits/',
        '/tickets/',
        '/incidents/',
        '/threatintel/',
        '/threat-intel/',
        '/data-exchange/',
        '/reports/executive/',
        '/ai/',
    )

    _SUPERADMIN_ALLOWED_PREFIXES = (
        '/admin/',
        '/platform/',
        '/organizations/new/',
        '/login/',
        '/logout/',
        '/password-change/',
        '/mfa/',
        '/help/',
        '/static/',
    )

    _SUPERADMIN_EXACT_ALLOWED = frozenset({
        '/admin',
        '/settings/',
        '/settings/theme/',
        '/settings/sign-out-all/',
        '/admin-ui/service-runs/',
        '/favicon.ico',
    })

    def __init__(self, get_response):
        self.get_response = get_response

    @classmethod
    def is_client_grc_path(cls, path: str) -> bool:
        return path == '/' or path.startswith(cls._CLIENT_GRC_PREFIXES)

    @classmethod
    def is_superadmin_allowed_path(cls, path: str) -> bool:
        if path in cls._SUPERADMIN_EXACT_ALLOWED:
            return True
        if path.startswith(cls._SUPERADMIN_ALLOWED_PREFIXES):
            return True
        # Allow /organizations/<int>/edit/ metadata edits ONLY (not members/frameworks/switch/exit)
        if path.startswith('/organizations/') and path.endswith('/edit/'):
            mid = path[len('/organizations/'):-len('/edit/')]
            if mid.isdigit():
                return True
        return False

    def __call__(self, request):
        user = getattr(request, 'user', None)
        if user is not None and getattr(user, 'is_authenticated', False):
            if getattr(user, 'is_superadmin', False):
                if request.path == '/':
                    return redirect('core:platform_dashboard')
                if not self.is_superadmin_allowed_path(request.path):
                    return render(
                        request,
                        '403.html',
                        {
                            'request_path': request.path,
                            'message': (
                                'Platform Superadmins are restricted to Django Base (/admin/) '
                                'and Platform Overview (/platform/) to create Organizations '
                                'and Organization Admins.'
                            ),
                        },
                        status=403,
                    )
                return self.get_response(request)

            if (
                getattr(user, 'can_switch_organizations', False)
                and getattr(request, 'organization', None) is None
                and self.is_client_grc_path(request.path)
                and getattr(user, 'is_auditor', False)
            ):
                from django.contrib import messages

                messages.info(
                    request,
                    'Select a client organization to open its GRC workspace.',
                )
                return redirect('core:portfolio')

        return self.get_response(request)


class RLSMiddleware:
    """Set the PostgreSQL row-level-security context for each request.

    Django connections start with ``app.bypass_rls = 'on'`` (configured in
    ``DATABASES['default']['OPTIONS']``) so management commands and migrations
    are not constrained. Ordinary requests - including anonymous ones - switch
    it off; authenticated requests also supply their department/user/organization.
    Superusers keep the bypass. The values are reset in ``finally`` so a reused
    connection cannot inherit them.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    @staticmethod
    def _set_context(bypass, department_id, user_id, org_read='off', organization_id='', is_org_admin='off'):
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT set_config('app.bypass_rls', %s, false),
                       set_config('app.department_id', %s, false),
                       set_config('app.user_id', %s, false),
                       set_config('app.org_read', %s, false),
                       set_config('app.organization_id', %s, false),
                       set_config('app.is_org_admin', %s, false)
                """,
                [bypass, department_id, user_id, org_read, organization_id, is_org_admin],
            )

    @staticmethod
    def _context_for_user(user, request=None):
        org = getattr(request, 'organization', None) if request is not None else None
        if org is None and user is not None and getattr(user, 'is_authenticated', False):
            from .tenancy import get_current_organization, get_default_organization_for_user
            org = get_current_organization() or get_default_organization_for_user(user)
        org_id = str(org.pk) if getattr(org, 'pk', None) else ''

        if user is not None and user.is_authenticated and user.is_superuser:
            return 'on', '', '', 'on', org_id, 'off'
        if user is not None and user.is_authenticated:
            dept = getattr(user, 'department', None)
            org_read = 'on' if (dept and getattr(dept, 'has_org_read_oversight', False)) else 'off'
            is_org_admin = 'on' if getattr(user, 'is_org_admin', False) else 'off'
            return 'off', str(user.department_id or ''), str(user.pk), org_read, org_id, is_org_admin
        return 'off', '', '', 'off', '', 'off'

    @classmethod
    def activate_for_user(cls, user):
        """Refresh the DB context after a view logs a user in mid-request."""
        if connection.vendor != 'postgresql':
            return
        cls._set_context(*cls._context_for_user(user))

    def __call__(self, request):
        if connection.vendor != 'postgresql':
            return self.get_response(request)

        user = getattr(request, 'user', None)
        self._set_context(*self._context_for_user(user, request=request))
        try:
            return self.get_response(request)
        finally:
            if not connection.needs_rollback:
                self._set_context('on', '', '', 'off', '', 'off')


# ---------------------------------------------------------------------------
# Security headers / Content-Security-Policy
# ---------------------------------------------------------------------------

_CSP_APP = (
    "default-src 'self'; "
    "base-uri 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net data:; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "style-src-attr 'unsafe-inline'; "
    "script-src 'self' 'nonce-{nonce}' https://cdn.jsdelivr.net https://unpkg.com; "
    "script-src-attr 'none'; "
    "connect-src 'self'; "
    "media-src 'self'; "
    "worker-src 'self' blob:; "
    "manifest-src 'self'"
)

# Django admin ships its own inline bootstrap script; allow it on that path
# only. Admin output is framework-controlled and still auto-escaped.
_CSP_ADMIN = (
    "default-src 'self'; "
    "base-uri 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'"
)


class SecurityHeadersMiddleware:
    """Attach a nonce-based CSP and other browser hardening headers."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.csp_nonce = secrets.token_urlsafe(18)
        response = self.get_response(request)

        nonce = getattr(request, 'csp_nonce', '')
        if request.path.startswith(('/admin/', '/org-admin/db/')):
            csp = _CSP_ADMIN
        else:
            csp = _CSP_APP.format(nonce=nonce)
        response.headers['Content-Security-Policy'] = csp
        response.headers['X-Permitted-Cross-Domain-Policies'] = 'none'
        response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
        response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
        response.headers['Permissions-Policy'] = (
            'camera=(), microphone=(), geolocation=(), payment=(), '
            'usb=(), interest-cohort=()'
        )
        user = getattr(request, 'user', None)
        if (
            user is not None
            and getattr(user, 'is_authenticated', False)
            and not request.path.startswith('/static/')
            and 'Cache-Control' not in response.headers
        ):
            response.headers['Cache-Control'] = 'no-store, private'
        return response


# ---------------------------------------------------------------------------
# CORS
# ---------------------------------------------------------------------------

class CorsLockdownMiddleware:
    """Emit CORS headers only for explicitly allowlisted origins.

    No cross-origin API is exposed by default. Credentials are never allowed;
    a future API must use a token, not the session cookie.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        origin = request.headers.get('Origin')
        allowed = {o.strip().rstrip('/') for o in getattr(settings, 'CORS_ALLOWED_ORIGINS', [])}
        if origin and origin.rstrip('/') in allowed:
            response.headers['Access-Control-Allow-Origin'] = origin
            existing = response.headers.get('Vary', '')
            response.headers['Vary'] = f'{existing}, Origin'.strip(', ') if existing else 'Origin'
        else:
            response.headers.pop('Access-Control-Allow-Origin', None)
            response.headers.pop('Access-Control-Allow-Credentials', None)
        return response


# ---------------------------------------------------------------------------
# Request validation / error context
# ---------------------------------------------------------------------------

class RequestIDMiddleware:
    """Give every request a correlation id and return it to the caller."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        supplied = (request.headers.get('X-Request-ID') or '').strip()
        if supplied and len(supplied) <= 128 and supplied.isprintable():
            request.request_id = supplied
        else:
            request.request_id = uuid.uuid4().hex
        response = self.get_response(request)
        response.headers.setdefault('X-Request-ID', request.request_id)
        return response


class AuditContextMiddleware:
    """Bind actor, route, IP, user-agent, and request_id for audit signal logging."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        from .audit_log import reset_audit_context, set_audit_context
        from .rate_limit import client_ip

        path = (getattr(request, 'path', '') or '')[:500]
        user = getattr(request, 'user', None)
        token = set_audit_context({
            'actor': user if getattr(user, 'is_authenticated', False) else None,
            'organization': getattr(request, 'organization', None),
            'http_method': (getattr(request, 'method', '') or '')[:16],
            'path': path,
            'ip_address': (client_ip(request) or '')[:64],
            'user_agent': (request.META.get('HTTP_USER_AGENT', '') or '')[:300],
            'request_id': (getattr(request, 'request_id', '') or '')[:64],
            'source': 'admin' if path.startswith(('/admin/', '/org-admin/db/')) else 'web',
        })
        try:
            return self.get_response(request)
        finally:
            reset_audit_context(token)


class RequestValidationMiddleware:
    """Reject malformed requests before they reach a view.

    This is a transport-level schema: path/query length, parameter names and
    value length, control characters, form content type and field sizes.  The
    domain-level schema (required fields, choices, dates, files) is enforced by
    Django forms and the explicit validators in ``core.input_validation``.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        try:
            validate_request(request)
        except InvalidInput as exc:
            logger.warning(
                'Rejected invalid request method=%s path=%s reason=%s',
                request.method, request.path, exc,
            )
            # This middleware runs before AuthenticationMiddleware, so make
            # sure template context processors see an anonymous user rather
            # than crashing on a missing attribute.
            if not hasattr(request, 'user'):
                from django.contrib.auth.models import AnonymousUser
                request.user = AnonymousUser()
            return render(
                request,
                '400.html',
                {'request_path': request.path},
                status=400,
            )
        return self.get_response(request)


class ErrorLoggingMiddleware:
    """Log unexpected exceptions with full detail before Django renders 500.

    The exception is re-raised so Django's normal error handling (including
    ``DEBUG`` behaviour and the custom 500 handler) is preserved.  Users never
    receive this log line; it is server-side only.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        try:
            return self.get_response(request)
        except Exception:
            user = getattr(request, 'user', None)
            logger.exception(
                'Unhandled request error request_id=%s method=%s path=%s user=%s',
                getattr(request, 'request_id', '-'),
                request.method,
                request.path,
                getattr(user, 'pk', 'anonymous'),
            )
            raise


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

class RateLimitMiddleware:
    """Apply the configurable request buckets from :mod:`core.rate_limit`.

    Auth routes are keyed per IP (the account-level backoff lives in
    ``core.login_throttle`` and the MFA views), use a stricter limit and engage
    exponential backoff.  Public routes get a moderate per-IP limit; signed-in
    reads/writes are keyed per user and are intentionally looser.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not getattr(settings, 'RATE_LIMIT_ENABLED', False):
            return self.get_response(request)
        if should_skip_rate_limit(request):
            return self.get_response(request)

        retry_after = check_request_limit(request)
        if retry_after:
            response = render(
                request,
                '429.html',
                {
                    'request_path': request.path,
                    'retry_after': retry_after,
                },
                status=429,
            )
            response.headers['Retry-After'] = str(retry_after)
            return response
        return self.get_response(request)


# ---------------------------------------------------------------------------
# MFA / forced password change
# ---------------------------------------------------------------------------

class MFAEnforcementMiddleware:
    """Keep a password-authenticated session in a pre-MFA state.

    ``ThrottledLoginView`` marks sessions of MFA-enabled users as unverified;
    every route except the verifier, logout and static/media is redirected to
    the verifier until the second factor succeeds.
    """

    EXEMPT_PREFIXES = ('/mfa/', '/logout/', '/login/', '/static/', '/media/')

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, 'user', None)
        if user is not None and user.is_authenticated:
            mfa = getattr(user, 'mfa', None)
            enabled = bool(mfa and mfa.enabled)
            exempt = request.path.startswith(self.EXEMPT_PREFIXES)
            if enabled and not request.session.get('mfa_verified', False) and not exempt:
                target = reverse('core:mfa_verify')
                next_url = quote(request.get_full_path(), safe='/')
                return redirect(f'{target}?next={next_url}')
            if (
                not enabled
                and getattr(settings, 'MFA_REQUIRED_FOR_STAFF', False)
                and (user.is_staff or user.is_superuser)
                and not exempt
            ):
                return redirect('core:mfa_setup')
        return self.get_response(request)


class ForcePasswordChangeMiddleware:
    """Force accounts still using a seeded/default password to rotate it."""

    EXEMPT_PREFIXES = (
        '/password-change/', '/logout/', '/login/', '/mfa/', '/static/', '/media/',
    )

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, 'user', None)
        if (
            user is not None
            and user.is_authenticated
            and getattr(user, 'must_change_password', False)
            and not request.path.startswith(self.EXEMPT_PREFIXES)
        ):
            return redirect('password_change')
        return self.get_response(request)


# ---------------------------------------------------------------------------
# Idle and absolute session timeouts
# ---------------------------------------------------------------------------

SESSION_STARTED_AT_KEY = '_session_started_at'
SESSION_LAST_ACTIVITY_KEY = '_session_last_activity'


def session_timeouts_for_user(user):
    """Return ``(idle_seconds, absolute_seconds)`` for ``user``.

    Normal users get 30 minutes idle and 8 hours absolute lifetime;
    superadmins get 15 minutes idle and 8 hours absolute lifetime.
    """
    absolute = int(getattr(settings, 'SESSION_ABSOLUTE_TIMEOUT', 8 * 60 * 60))
    if getattr(user, 'is_superuser', False):
        idle = int(getattr(settings, 'SESSION_SUPERADMIN_IDLE_TIMEOUT', 15 * 60))
    else:
        idle = int(getattr(settings, 'SESSION_IDLE_TIMEOUT', 30 * 60))
    return idle, absolute


class SessionTimeoutMiddleware:
    """Enforce per-role idle and 8-hour absolute session timeouts."""

    EXEMPT_PREFIXES = ('/logout/', '/login/', '/static/')

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, 'user', None)
        if (
            user is None
            or not user.is_authenticated
            or request.path.startswith(self.EXEMPT_PREFIXES)
        ):
            return self.get_response(request)

        now = time.time()
        idle_limit, absolute_limit = session_timeouts_for_user(user)
        started_at = request.session.get(SESSION_STARTED_AT_KEY)
        last_activity = request.session.get(SESSION_LAST_ACTIVITY_KEY)

        if started_at is None:
            started_at = now
            request.session[SESSION_STARTED_AT_KEY] = now
        if last_activity is None:
            last_activity = now
            request.session[SESSION_LAST_ACTIVITY_KEY] = now

        reason = None
        if (now - float(started_at)) >= absolute_limit:
            reason = 'absolute'
        elif (now - float(last_activity)) >= idle_limit:
            reason = 'idle'

        if reason:
            from django.contrib.auth import logout

            logout(request)
            login_url = reverse(settings.LOGIN_URL)
            next_url = quote(request.get_full_path(), safe='/')
            target = f'{login_url}?expired={reason}&next={next_url}'
            if request.headers.get('HX-Request') == 'true':
                return HttpResponse(status=204, headers={'HX-Redirect': target})
            return redirect(target)

        request.session[SESSION_LAST_ACTIVITY_KEY] = now
        remaining_abs = max(1, int(absolute_limit - (now - float(started_at))))
        request.session.set_expiry(min(idle_limit, remaining_abs))
        return self.get_response(request)
