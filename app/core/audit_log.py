"""Forensic superadmin audit trail: persistent DB records + rotating .log/.jsonl files.

Captures WHO performed an action, WHAT changed (record & field-level before -> after
diffs), WHERE (route, HTTP method, owning department), HOW (UI/Admin/CLI source,
client IP, user-agent summary, request ID), and WHEN.
"""
from __future__ import annotations

import contextvars
import json
import logging
import os
import threading
from pathlib import Path

from django.conf import settings
from django.db import OperationalError, ProgrammingError, connection, models
from django.utils import timezone

from .logging_filters import redact

try:
    import fcntl as _fcntl
except ImportError:  # Windows host outside Docker container
    _fcntl = None

logger = logging.getLogger(__name__)

_request_context: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    '_audit_request_context', default=None
)
_file_lock = threading.Lock()


def set_audit_context(ctx: dict):
    """Bind request metadata for downstream model/auth signal handlers."""
    return _request_context.set(ctx)


def get_audit_context() -> dict | None:
    return _request_context.get()


def reset_audit_context(token) -> None:
    _request_context.reset(token)


class AuditLog(models.Model):
    """Append-only forensic log entry readable only by superadmins."""

    ACTION_CHOICES = [
        ('created',          'Created'),
        ('updated',          'Updated'),
        ('deleted',          'Deleted'),
        ('login',            'Signed In'),
        ('logout',           'Signed Out'),
        ('login_failed',     'Failed Sign-In'),
        ('password_reset',   'Password Reset'),
        ('sessions_revoked', 'Sessions Revoked'),
    ]
    SOURCE_CHOICES = [
        ('web',   'Web UI'),
        ('admin', 'Django Admin'),
        ('cli',   'System / CLI'),
    ]

    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    # WHO
    actor = models.ForeignKey(
        'core.User',
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='audit_logs',
    )
    actor_username = models.CharField(max_length=150, blank=True, db_index=True)
    actor_full_name = models.CharField(max_length=255, blank=True)
    actor_role = models.CharField(max_length=40, blank=True)
    actor_department = models.CharField(max_length=150, blank=True)

    # WHAT
    action = models.CharField(max_length=32, choices=ACTION_CHOICES, db_index=True)
    app_label = models.CharField(max_length=64, blank=True, db_index=True)
    model_name = models.CharField(max_length=64, blank=True, db_index=True)
    model_label = models.CharField(max_length=120, blank=True)
    object_id = models.CharField(max_length=64, blank=True, db_index=True)
    object_repr = models.CharField(max_length=300, blank=True)
    record_department = models.CharField(max_length=150, blank=True)
    organization = models.ForeignKey(
        'core.Organization',
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='audit_logs',
    )
    organization_name = models.CharField(max_length=200, blank=True, db_index=True)
    changes = models.JSONField(default=list, blank=True)
    summary = models.TextField(blank=True)

    # WHERE & HOW
    http_method = models.CharField(max_length=16, blank=True)
    path = models.CharField(max_length=500, blank=True)
    ip_address = models.CharField(max_length=64, blank=True, db_index=True)
    user_agent = models.CharField(max_length=300, blank=True)
    request_id = models.CharField(max_length=64, blank=True, db_index=True)
    source = models.CharField(
        max_length=20, choices=SOURCE_CHOICES, default='web', db_index=True
    )

    class Meta:
        ordering = ['-timestamp', '-id']
        verbose_name = 'Audit log'
        verbose_name_plural = 'Audit logs'
        indexes = [
            models.Index(fields=['-timestamp'], name='core_audit_ts_idx'),
            models.Index(fields=['app_label', 'model_name'], name='core_audit_model_idx'),
            models.Index(fields=['actor_username', '-timestamp'], name='core_audit_actor_idx'),
            models.Index(fields=['action', '-timestamp'], name='core_audit_action_idx'),
        ]

    def __str__(self):
        return f'[{self.action}] {self.actor_username or "System"} -> {self.model_label} {self.object_repr}'

    @property
    def short_user_agent(self) -> str:
        ua = (self.user_agent or '').strip()
        if not ua:
            return '—'
        lower = ua.lower()
        if 'edg/' in lower:
            browser = 'Edge'
        elif 'chrome/' in lower and 'chromium' not in lower:
            browser = 'Chrome'
        elif 'firefox/' in lower:
            browser = 'Firefox'
        elif 'safari/' in lower and 'chrome/' not in lower:
            browser = 'Safari'
        elif 'curl/' in lower:
            browser = 'curl'
        elif 'python' in lower:
            browser = 'Python client'
        else:
            browser = ua.split(' ')[0][:40]

        if 'windows' in lower:
            os_name = 'Windows'
        elif 'mac os x' in lower or 'macintosh' in lower:
            os_name = 'macOS'
        elif 'linux' in lower:
            os_name = 'Linux'
        elif 'android' in lower:
            os_name = 'Android'
        elif 'iphone' in lower or 'ipad' in lower:
            os_name = 'iOS'
        else:
            os_name = ''
        return f'{browser} / {os_name}' if os_name else browser


def get_audit_log_dir() -> Path:
    default_dir = Path(settings.BASE_DIR) / 'logs'
    return Path(getattr(settings, 'AUDIT_LOG_DIR', default_dir))


def get_audit_log_paths() -> tuple[Path, Path]:
    log_dir = get_audit_log_dir()
    return log_dir / 'audit_trail.log', log_dir / 'audit_trail.jsonl'


def format_audit_log_line(entry: AuditLog) -> str:
    """Format an AuditLog record as a single human-readable forensic log line."""
    ts = timezone.localtime(entry.timestamp).strftime('%Y-%m-%d %H:%M:%S %Z')
    who = entry.actor_username or 'system'
    who_meta = ' | '.join(
        p for p in (entry.actor_role, entry.actor_department) if p
    )
    who_str = f'{who} ({who_meta})' if who_meta else who

    obj_id_part = f' #{entry.object_id}' if entry.object_id else ''
    what_str = f'{entry.model_label or "System"}{obj_id_part} "{entry.object_repr or "—"}"'

    where_parts = [p for p in (entry.http_method, entry.path) if p]
    where_str = ' '.join(where_parts) if where_parts else 'internal'
    if entry.organization_name:
        where_str += f' [org={entry.organization_name}]'
    if entry.record_department:
        where_str += f' [record_dept={entry.record_department}]'

    how_str = (
        f'{entry.get_source_display()} ip={entry.ip_address or "-"} '
        f'req={entry.request_id or "-"} ua="{entry.short_user_agent}"'
    )

    if entry.changes:
        diffs = []
        for ch in entry.changes[:20]:
            label = ch.get('label') or ch.get('field') or 'field'
            old_v = ch.get('old', '')
            new_v = ch.get('new', '')
            if old_v != '' and new_v != '':
                diffs.append(f'{label}: {old_v} -> {new_v}')
            elif new_v != '':
                diffs.append(f'{label}: +{new_v}')
            elif old_v != '':
                diffs.append(f'{label}: -{old_v}')
        if len(entry.changes) > 20:
            diffs.append(f'(+{len(entry.changes) - 20} more)')
        changes_str = '; '.join(diffs)
    else:
        changes_str = entry.summary or '—'

    line = (
        f'[{ts}] [{entry.action.upper()}] WHO={who_str} | WHAT={what_str} | '
        f'WHERE={where_str} | HOW={how_str} | CHANGES={changes_str}'
    )
    return redact(line).replace('\n', ' ')


def format_audit_jsonl_line(entry: AuditLog) -> str:
    """Serialize an AuditLog record as a single-line JSON string."""
    payload = {
        'timestamp': entry.timestamp.isoformat(),
        'id': entry.pk,
        'action': entry.action,
        'source': entry.source,
        'who': {
            'user_id': entry.actor_id,
            'username': entry.actor_username,
            'full_name': entry.actor_full_name,
            'role': entry.actor_role,
            'department': entry.actor_department,
        },
        'what': {
            'app_label': entry.app_label,
            'model_name': entry.model_name,
            'model_label': entry.model_label,
            'object_id': entry.object_id,
            'object_repr': redact(entry.object_repr),
            'changes': entry.changes,
            'summary': redact(entry.summary),
        },
        'where': {
            'path': redact(entry.path),
            'organization': entry.organization_name,
            'record_department': entry.record_department,
        },
        'how': {
            'http_method': entry.http_method,
            'ip_address': entry.ip_address,
            'user_agent': entry.user_agent,
            'request_id': entry.request_id,
        },
    }
    return json.dumps(payload, ensure_ascii=False, default=str)


def _rotate_if_needed(path: Path, max_bytes: int, backup_count: int) -> None:
    if max_bytes <= 0 or not path.exists():
        return
    try:
        if path.stat().st_size < max_bytes:
            return
    except OSError:
        return
    for idx in range(backup_count - 1, 0, -1):
        src = Path(f'{path}.{idx}')
        dst = Path(f'{path}.{idx + 1}')
        if src.exists():
            os.replace(src, dst)
    if backup_count > 0:
        os.replace(path, Path(f'{path}.1'))
    else:
        path.unlink(missing_ok=True)


def write_audit_log_files(entry: AuditLog) -> None:
    """Append an AuditLog entry to rotating human-readable .log and .jsonl files."""
    log_path, jsonl_path = get_audit_log_paths()
    max_bytes = int(getattr(settings, 'AUDIT_LOG_MAX_BYTES', 10 * 1024 * 1024))
    backup_count = int(getattr(settings, 'AUDIT_LOG_BACKUP_COUNT', 10))
    text_line = format_audit_log_line(entry) + '\n'
    json_line = format_audit_jsonl_line(entry) + '\n'

    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        lock_file_path = log_path.parent / '.audit_trail.lock'
        with _file_lock:
            with open(lock_file_path, 'a+', encoding='utf-8') as lf:
                if _fcntl is not None:
                    _fcntl.flock(lf.fileno(), _fcntl.LOCK_EX)
                try:
                    _rotate_if_needed(log_path, max_bytes, backup_count)
                    with open(log_path, 'a', encoding='utf-8') as f:
                        f.write(text_line)
                        f.flush()

                    _rotate_if_needed(jsonl_path, max_bytes, backup_count)
                    with open(jsonl_path, 'a', encoding='utf-8') as f:
                        f.write(json_line)
                        f.flush()
                finally:
                    if _fcntl is not None:
                        _fcntl.flock(lf.fileno(), _fcntl.LOCK_UN)
    except Exception:
        logger.exception('Failed to append AuditLog #%s to disk log files', entry.pk)


def _actor_metadata(actor) -> tuple[object, str, str, str, str]:
    if actor is not None and getattr(actor, 'is_authenticated', False):
        username = (getattr(actor, 'username', '') or '')[:150]
        full_name = (actor.get_full_name() or '')[:255] if hasattr(actor, 'get_full_name') else ''
        if getattr(actor, 'is_superuser', False) or getattr(actor, 'is_superadmin', False):
            role = 'Superadmin'
        elif getattr(actor, 'role', '') in ('LEAD_AUDITOR', 'AUDIT_ASSISTANT'):
            role = actor.role_label
        elif getattr(actor, 'is_hod', False):
            role = 'HOD'
        elif getattr(actor, 'role', '') == 'COMPLIANCE_OFFICER':
            role = 'Compliance Officer'
        else:
            role = 'Standard Staff'
        dept = getattr(actor, 'department', None)
        dept_name = (dept.name if dept else '')[:150]
        return actor, username, full_name, role, dept_name
    return None, '', '', 'System', ''


def record_audit_event(
    *,
    action: str,
    actor=None,
    actor_username: str | None = None,
    actor_role: str | None = None,
    app_label: str = '',
    model_name: str = '',
    model_label: str = '',
    object_id: str = '',
    object_repr: str = '',
    record_department: str = '',
    organization=None,
    changes: list | None = None,
    summary: str = '',
    source: str | None = None,
    request=None,
) -> AuditLog | None:
    """Persist an AuditLog row and append it to the on-disk rotating log files."""
    ctx = get_audit_context() or {}

    if request is not None:
        from .rate_limit import client_ip

        req_user = getattr(request, 'user', None)
        if actor is None and getattr(req_user, 'is_authenticated', False):
            actor = req_user
        http_method = (getattr(request, 'method', '') or '')[:16]
        path = (getattr(request, 'path', '') or '')[:500]
        ip_address = (client_ip(request) or '')[:64]
        user_agent = (request.META.get('HTTP_USER_AGENT', '') or '')[:300]
        request_id = (getattr(request, 'request_id', '') or '')[:64]
        default_source = 'admin' if path.startswith(('/admin/', '/org-admin/db/')) else 'web'
        if organization is None:
            organization = getattr(request, 'organization', None)
    else:
        if actor is None:
            ctx_actor = ctx.get('actor')
            if getattr(ctx_actor, 'is_authenticated', False):
                actor = ctx_actor
        http_method = (ctx.get('http_method') or '')[:16]
        path = (ctx.get('path') or '')[:500]
        ip_address = (ctx.get('ip_address') or '')[:64]
        user_agent = (ctx.get('user_agent') or '')[:300]
        request_id = (ctx.get('request_id') or '')[:64]
        default_source = ctx.get('source') or ('admin' if path.startswith(('/admin/', '/org-admin/db/')) else ('web' if path else 'cli'))
        if organization is None:
            organization = ctx.get('organization')

    if organization is None:
        from .tenancy import get_current_organization
        organization = get_current_organization()
    org_id = getattr(organization, 'pk', None)
    org_name = (getattr(organization, 'name', '') or '')[:200]

    actor_obj, username, full_name, role, dept_name = _actor_metadata(actor)
    if actor_username is not None:
        username = actor_username[:150]
    if actor_role is not None:
        role = actor_role[:40]
    elif not username and not path:
        role = 'System'

    try:
        prev_bypass = None
        if connection.vendor == 'postgresql':
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_setting('app.bypass_rls', true)")
                row = cursor.fetchone()
                prev_bypass = row[0] if row else ''
                cursor.execute("SELECT set_config('app.bypass_rls', 'on', false)")
        try:
            entry = AuditLog.objects.create(
                actor=actor_obj,
                actor_username=username,
                actor_full_name=full_name,
                actor_role=role,
                actor_department=dept_name,
                action=action,
                app_label=app_label[:64],
                model_name=model_name[:64],
                model_label=model_label[:120],
                object_id=str(object_id)[:64],
                object_repr=redact(object_repr)[:300],
                record_department=str(record_department)[:150],
                organization_id=org_id,
                organization_name=org_name,
                changes=changes or [],
                summary=redact(summary),
                http_method=http_method,
                path=redact(path)[:500],
                ip_address=ip_address,
                user_agent=user_agent,
                request_id=request_id,
                source=(source or default_source)[:20],
            )
        finally:
            if prev_bypass is not None and connection.vendor == 'postgresql':
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT set_config('app.bypass_rls', %s, false)",
                        [prev_bypass or 'off'],
                    )
    except (OperationalError, ProgrammingError):
        return None

    write_audit_log_files(entry)
    return entry
