"""TOTP (RFC 6238) helpers used by the MFA views.

Implemented with the standard library only: no extra service, no QR-image
dependency and no secret ever leaves the server. The enrolment page displays
the base32 secret and an ``otpauth://`` URI, both of which every mainstream
authenticator app accepts via manual entry.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

DEFAULT_STEP = 30
DEFAULT_DIGITS = 6


def generate_secret(num_bytes=20):
    """Return a new base32 TOTP secret (160 bits, no padding)."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode('ascii').rstrip('=')


def _decode_secret(secret):
    padded = secret.strip().upper()
    padded += '=' * ((8 - len(padded) % 8) % 8)
    return base64.b32decode(padded, casefold=True)


def totp_code(secret, at=None, step=DEFAULT_STEP, digits=DEFAULT_DIGITS):
    """Return the TOTP for ``at`` (a UNIX timestamp or datetime)."""
    if at is None:
        at = time.time()
    elif hasattr(at, 'timestamp'):
        at = at.timestamp()
    counter = int(at) // step
    digest = hmac.new(
        _decode_secret(secret),
        struct.pack('>Q', counter),
        hashlib.sha1,
    ).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def verify_totp(secret, code, at=None, window=1, step=DEFAULT_STEP, digits=DEFAULT_DIGITS):
    """Verify ``code`` allowing ``window`` steps of clock drift either way."""
    code = (code or '').strip().replace(' ', '')
    if not code.isdigit() or len(code) != digits:
        return False
    if at is None:
        at = time.time()
    elif hasattr(at, 'timestamp'):
        at = at.timestamp()
    for offset in range(-window, window + 1):
        if hmac.compare_digest(
            totp_code(secret, at=at + offset * step, step=step, digits=digits),
            code,
        ):
            return True
    return False


def build_otpauth_uri(secret, account_name, issuer='GRC Nexus'):
    """Build the standard ``otpauth://totp/...`` enrolment URI."""
    label = quote(f'{issuer}:{account_name}', safe='')
    query = urlencode({
        'secret': secret,
        'issuer': issuer,
        'algorithm': 'SHA1',
        'digits': DEFAULT_DIGITS,
        'period': DEFAULT_STEP,
    })
    return f'otpauth://totp/{label}?{query}'


def generate_backup_codes(count=10):
    """Return human-friendly one-time backup codes (e.g. ``A1B2-C3D4``)."""
    codes = []
    for _ in range(count):
        raw = secrets.token_hex(4).upper()
        codes.append(f'{raw[:4]}-{raw[4:]}')
    return codes


def normalize_backup_code(code):
    return (code or '').strip().replace(' ', '').replace('-', '').upper()


def build_qr_svg(uri):
    """Render an offline inline SVG QR code for an ``otpauth://`` URI."""
    from .qr import qr_svg
    return qr_svg(uri, box_px=4, quiet_modules=3, label='Two-factor authentication QR code')


def get_org_mfa_status_map(org) -> dict[int, dict]:
    """Return non-secret MFA status metadata (no secrets/backup codes) keyed by ``user_id``."""
    if org is None or getattr(org, 'pk', None) is None:
        return {}
    from django.db import connection

    if connection.vendor == 'postgresql':
        with connection.cursor() as cursor:
            cursor.execute(
                'SELECT user_id, enabled, confirmed_at, last_used_at FROM grc_org_mfa_status(%s)',
                [org.pk],
            )
            return {
                row[0]: {
                    'user_id': row[0],
                    'enabled': bool(row[1]),
                    'confirmed_at': row[2],
                    'last_used_at': row[3],
                }
                for row in cursor.fetchall()
            }

    from .models import OrganizationMember, UserMFA
    from .tenancy import organization_user_ids

    other_ids = set(OrganizationMember.objects.exclude(organization=org).values_list('user_id', flat=True))
    allowed_ids = organization_user_ids(org) - other_ids
    if not allowed_ids:
        return {}
    rows = UserMFA.objects.filter(
        user_id__in=allowed_ids, user__is_superuser=False
    ).values('user_id', 'enabled', 'confirmed_at', 'last_used_at')
    return {
        row['user_id']: {
            'user_id': row['user_id'],
            'enabled': bool(row['enabled']),
            'confirmed_at': row['confirmed_at'],
            'last_used_at': row['last_used_at'],
        }
        for row in rows
    }


def org_admin_delete_mfa(org, target_user) -> int:
    """Safely remove a non-superuser exclusive org member's MFA row without granting SELECT on secrets."""
    if org is None or target_user is None:
        return 0
    from django.db import connection

    if connection.vendor == 'postgresql':
        with connection.cursor() as cursor:
            cursor.execute(
                'SELECT grc_org_admin_delete_mfa(%s, %s)',
                [org.pk, target_user.pk],
            )
            row = cursor.fetchone()
            return int(row[0] or 0) if row else 0

    from .models import OrganizationMember, UserMFA

    if getattr(target_user, 'is_superuser', False):
        return 0
    if OrganizationMember.objects.filter(user=target_user).exclude(organization=org).exists():
        return 0
    deleted_count, _ = UserMFA.objects.filter(user=target_user).delete()
    return deleted_count
