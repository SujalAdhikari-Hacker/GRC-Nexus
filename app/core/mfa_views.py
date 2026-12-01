"""Enrolment, verification and recovery for TOTP multi-factor auth."""
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.hashers import check_password, make_password
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from .audit_log import record_audit_event
from .input_validation import InvalidInput, text
from .mfa import (
    build_otpauth_uri, build_qr_svg, generate_backup_codes, generate_secret,
    normalize_backup_code, verify_totp,
)
from .models import UserMFA
from .rate_limit import FailureBackoff, client_ip


def _default_landing_url(user):
    if getattr(user, 'is_superadmin', False):
        return reverse('core:platform_dashboard')
    if getattr(user, 'is_auditor', False):
        return reverse('core:portfolio')
    return reverse('core:dashboard')


def _safe_next(request):
    candidate = (
        request.POST.get('next')
        or request.GET.get('next')
        or request.session.get('mfa_next')
    )
    if (
        candidate
        and len(candidate) <= 2000
        and url_has_allowed_host_and_scheme(
            candidate,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        )
    ):
        return candidate
    return _default_landing_url(getattr(request, 'user', None))


def _mfa_backoffs(request):
    return (
        FailureBackoff(
            'grc:mfa-user',
            max_failures=getattr(settings, 'MFA_MAX_FAILURES', 5),
            window=getattr(settings, 'MFA_FAILURE_WINDOW', 300),
            base=getattr(settings, 'MFA_BACKOFF_BASE_SECONDS', 30),
            maximum=getattr(settings, 'MFA_BACKOFF_MAX_SECONDS', 900),
            multiplier=getattr(settings, 'MFA_BACKOFF_MULTIPLIER', 2),
        ),
        FailureBackoff(
            'grc:mfa-ip',
            max_failures=getattr(settings, 'MFA_IP_MAX_FAILURES', 20),
            window=getattr(settings, 'MFA_FAILURE_WINDOW', 300),
            base=getattr(settings, 'MFA_BACKOFF_BASE_SECONDS', 30),
            maximum=getattr(settings, 'MFA_BACKOFF_MAX_SECONDS', 900),
            multiplier=getattr(settings, 'MFA_BACKOFF_MULTIPLIER', 2),
        ),
    )


def _mfa_wait(request):
    user_backoff, ip_backoff = _mfa_backoffs(request)
    return max(
        user_backoff.retry_after(f'user:{request.user.pk}'),
        ip_backoff.retry_after(client_ip(request)),
    )


def _mfa_failure(request):
    user_backoff, ip_backoff = _mfa_backoffs(request)
    user_backoff.register_failure(f'user:{request.user.pk}')
    ip_backoff.register_failure(client_ip(request))


def _mfa_success(request):
    user_backoff, _ = _mfa_backoffs(request)
    user_backoff.clear(f'user:{request.user.pk}')


def _code(request, field='code'):
    # 32 characters is enough for a six-digit TOTP or an 8/9-character backup
    # code, and stops a huge value from reaching the verifier.
    return text(
        request.POST.get(field, ''), field, 32,
        allow_blank=True, strip=True,
    )


def _password_input(request, field='password'):
    return text(
        request.POST.get(field, ''), field, 4096,
        allow_blank=True,
    )


def _consume_backup_code(mfa, code):
    normalized = normalize_backup_code(code)
    if not normalized:
        return False
    for index, hashed in enumerate(list(mfa.backup_codes or [])):
        if check_password(normalized, hashed):
            remaining = list(mfa.backup_codes)
            remaining.pop(index)
            mfa.backup_codes = remaining
            mfa.save(update_fields=['backup_codes'])
            return True
    return False


def _audit_mfa(request, action, target_user, summary):
    try:
        record_audit_event(
            action=action,
            actor=request.user,
            app_label='core',
            model_name='usermfa',
            model_label='Two-Factor Auth',
            object_id=str(target_user.pk),
            object_repr=target_user.username,
            record_department=getattr(getattr(target_user, 'department', None), 'name', '') or '',
            organization=getattr(request, 'organization', None),
            summary=summary,
            request=request,
        )
    except Exception:
        pass


def _setup_context(request, mfa):
    uri = build_otpauth_uri(
        mfa.secret, request.user.get_username(), settings.MFA_ISSUER
    )
    return {
        'mfa': mfa,
        'otpauth_uri': uri,
        'qr_svg': build_qr_svg(uri),
        'secret': mfa.secret,
    }


@login_required
@never_cache
def mfa_setup(request):
    mfa, _ = UserMFA.objects.get_or_create(
        user=request.user, defaults={'secret': generate_secret()}
    )
    if not mfa.secret:
        mfa.secret = generate_secret()
        mfa.save(update_fields=['secret'])

    if request.method == 'POST' and not mfa.enabled:
        if request.POST.get('action') == 'reset_secret':
            mfa.secret = generate_secret()
            mfa.save(update_fields=['secret'])
            messages.info(request, 'Generated a fresh authenticator setup key.')
            return render(request, 'core/mfa_setup.html', _setup_context(request, mfa))

        wait = _mfa_wait(request)
        if wait:
            messages.error(
                request,
                'Too many incorrect codes. Wait a few minutes and try again.',
            )
            ctx = _setup_context(request, mfa)
            ctx['retry_after'] = wait
            return render(request, 'core/mfa_setup.html', ctx, status=429)

        try:
            code = _code(request)
        except InvalidInput:
            code = ''

        if code and verify_totp(mfa.secret, code):
            codes = generate_backup_codes()
            mfa.enabled = True
            mfa.confirmed_at = timezone.now()
            mfa.backup_codes = [
                make_password(normalize_backup_code(c)) for c in codes
            ]
            mfa.save()
            _mfa_success(request)
            request.session['mfa_verified'] = True
            _audit_mfa(
                request,
                'updated',
                request.user,
                f'{request.user.username} opted in to TOTP two-factor authentication.',
            )
            messages.success(
                request,
                'Two-factor authentication is now enabled. Store the backup '
                'codes somewhere safe — they will not be shown again.',
            )
            return render(
                request, 'core/mfa_backup_codes.html', {'codes': codes}
            )
        _mfa_failure(request)
        messages.error(
            request,
            'That verification code was not valid. Scan the QR code or enter the '
            'setup key, then type the current 6-digit code.',
        )

    return render(request, 'core/mfa_setup.html', _setup_context(request, mfa))


@login_required
@require_POST
@never_cache
def mfa_disable(request):
    mfa = getattr(request.user, 'mfa', None)
    if not mfa or not mfa.enabled:
        messages.info(request, 'Two-factor authentication is not enabled.')
        return redirect('core:settings')

    if _mfa_wait(request):
        messages.error(
            request,
            'Too many incorrect codes. Wait a few minutes and try again.',
        )
        return redirect('core:mfa_setup')

    try:
        password = _password_input(request)
        code = _code(request)
    except InvalidInput:
        password = ''
        code = ''

    if not password or not request.user.check_password(password):
        _mfa_failure(request)
        messages.error(
            request,
            'To remove two-factor authentication, enter your password and a '
            'current authenticator or backup code.',
        )
        return redirect('core:mfa_setup')

    # Only consume a single-use backup code after the password check succeeds;
    # otherwise a wrong-password request could burn a valid recovery code.
    if not code or not (verify_totp(mfa.secret, code) or _consume_backup_code(mfa, code)):
        _mfa_failure(request)
        messages.error(
            request,
            'To remove two-factor authentication, enter your password and a '
            'current authenticator or backup code.',
        )
        return redirect('core:mfa_setup')

    _mfa_success(request)
    mfa.delete()
    request.user.revoke_sessions()
    update_session_auth_hash(request, request.user)
    request.session['mfa_verified'] = True
    _audit_mfa(
        request,
        'deleted',
        request.user,
        f'{request.user.username} removed their two-factor authentication.',
    )
    messages.success(request, 'Two-factor authentication has been removed from your account.')
    return redirect('core:settings')


@login_required
@require_POST
@never_cache
def mfa_regenerate_backup_codes(request):
    mfa = getattr(request.user, 'mfa', None)
    if not mfa or not mfa.enabled:
        messages.info(request, 'Enable two-factor authentication first.')
        return redirect('core:mfa_setup')
    if _mfa_wait(request):
        messages.error(
            request,
            'Too many incorrect codes. Wait a few minutes and try again.',
        )
        return redirect('core:mfa_setup')

    try:
        password = _password_input(request)
        code = _code(request)
    except InvalidInput:
        password = ''
        code = ''

    if not password or not request.user.check_password(password):
        _mfa_failure(request)
        messages.error(request, 'Password is incorrect.')
        return redirect('core:mfa_setup')
    if not code or not verify_totp(mfa.secret, code):
        _mfa_failure(request)
        messages.error(request, 'Enter a current authenticator code.')
        return redirect('core:mfa_setup')

    codes = generate_backup_codes()
    mfa.backup_codes = [make_password(normalize_backup_code(c)) for c in codes]
    mfa.save(update_fields=['backup_codes'])
    _mfa_success(request)
    _audit_mfa(
        request,
        'updated',
        request.user,
        f'{request.user.username} regenerated MFA backup codes.',
    )
    messages.success(request, 'New backup codes generated. Store them safely.')
    return render(request, 'core/mfa_backup_codes.html', {'codes': codes})


@login_required
@never_cache
def mfa_verify(request):
    mfa = getattr(request.user, 'mfa', None)
    if not mfa or not mfa.enabled:
        request.session['mfa_verified'] = True
        return redirect(_safe_next(request))
    if request.session.get('mfa_verified', False):
        return redirect(_safe_next(request))

    wait = _mfa_wait(request)
    if request.method == 'POST':
        if wait:
            messages.error(
                request,
                'Too many incorrect codes. Wait a few minutes and try again.',
            )
            return render(
                request, 'core/mfa_verify.html',
                {
                    'next': _safe_next(request),
                    'locked': True,
                    'retry_after': wait,
                },
                status=429,
            )
        try:
            code = _code(request)
        except InvalidInput:
            code = ''

        if code and (verify_totp(mfa.secret, code) or _consume_backup_code(mfa, code)):
            _mfa_success(request)
            request.session['mfa_verified'] = True
            request.session.cycle_key()
            mfa.last_used_at = timezone.now()
            mfa.save(update_fields=['last_used_at'])
            return redirect(_safe_next(request))

        _mfa_failure(request)
        wait = _mfa_wait(request)
        if wait:
            messages.error(
                request,
                'Too many incorrect codes. Wait a few minutes and try again.',
            )
            return render(
                request, 'core/mfa_verify.html',
                {
                    'next': _safe_next(request),
                    'locked': True,
                    'retry_after': wait,
                },
                status=429,
            )
        messages.error(
            request,
            'That code was not valid. Check the code and try again, or use a '
            'backup code.',
        )

    return render(request, 'core/mfa_verify.html', {
        'next': _safe_next(request),
        'locked': bool(wait),
        'retry_after': wait,
    })
