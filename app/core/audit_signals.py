"""Automatic capture of model mutations (via django-simple-history) and auth events."""
from __future__ import annotations

from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)
from django.dispatch import receiver
from simple_history.signals import post_create_historical_record

from .audit_log import record_audit_event
from .logging_filters import redact

_EXCLUDED_MODELS = {
    'core.notification',
    'core.userpreference',
    'core.auditlog',
}

_SKIP_UPDATE_FIELDS = {
    'updated_at',
    'updated_by',
    'created_at',
    'created_by',
}

_SENSITIVE_MARKERS = (
    'password',
    'secret',
    'token',
    'key',
    'backup_codes',
    'session_nonce',
    'hash',
)


def _is_sensitive_field(field_name: str) -> bool:
    lower = (field_name or '').lower()
    return any(marker in lower for marker in _SENSITIVE_MARKERS)


def _field_meta(model, field_name: str):
    try:
        return model._meta.get_field(field_name)
    except Exception:
        return None


def _field_label(model, field_name: str) -> str:
    field = _field_meta(model, field_name)
    if field is not None and getattr(field, 'verbose_name', None):
        label = str(field.verbose_name)
        return label[:1].upper() + label[1:]
    return field_name.replace('_', ' ').title()


def _format_value(model, field_name: str, val, *, empty_dash: bool = False) -> str:
    if _is_sensitive_field(field_name):
        return '[REDACTED]'
    if val is None or val == '':
        return '—' if empty_dash else ''

    field = _field_meta(model, field_name)
    if isinstance(val, bool):
        return 'Yes' if val else 'No'

    if field is not None:
        if getattr(field, 'choices', None):
            choice_map = dict(field.flatchoices)
            if val in choice_map:
                return str(choice_map[val])[:240]
        if getattr(field, 'is_relation', False) and getattr(field, 'many_to_one', False):
            rel_model = field.related_model
            if rel_model is not None and not hasattr(val, 'pk'):
                try:
                    rel_obj = rel_model.objects.filter(pk=val).first()
                    if rel_obj is not None:
                        val = str(rel_obj)
                except Exception:
                    pass

    text = redact(str(val)).strip()
    if len(text) > 240:
        text = text[:237] + '...'
    return text


def _resolve_record_department(obj) -> str:
    if obj is None:
        return ''
    visited = set()
    curr = obj
    while curr is not None and id(curr) not in visited:
        visited.add(id(curr))
        try:
            for attr in ('owner_dept', 'department'):
                dept = getattr(curr, attr, None)
                if dept is not None and hasattr(dept, 'name'):
                    return str(dept.name)
            if curr._meta.label_lower == 'core.department' and getattr(curr, 'name', None):
                return str(curr.name)
            next_parent = None
            for rel in (
                'audit', 'risk', 'control', 'vendor', 'policy', 'asset',
                'evidence', 'assessment', 'finding', 'kri', 'ticket',
            ):
                parent = getattr(curr, rel, None)
                if parent is not None and hasattr(parent, '_meta'):
                    next_parent = parent
                    break
            curr = next_parent
        except Exception:
            return ''
    return ''


def _snapshot_fields(model, source_obj, *, is_delete: bool) -> list[dict]:
    items = []
    for field in model._meta.fields:
        fname = field.name
        if fname in _SKIP_UPDATE_FIELDS or getattr(field, 'auto_created', False):
            continue
        raw = getattr(source_obj, f'{fname}_id', None) if field.is_relation else getattr(source_obj, fname, None)
        val_str = _format_value(model, fname, raw, empty_dash=False)
        if not val_str:
            continue
        items.append({
            'field': fname,
            'label': _field_label(model, fname),
            'old': val_str if is_delete else '',
            'new': '' if is_delete else val_str,
        })
        if len(items) >= 12:
            break
    return items


@receiver(post_create_historical_record)
def capture_model_history(sender, instance, history_instance, history_user=None, **kwargs):
    if instance is None or history_instance is None:
        return
    model = instance.__class__
    label_lower = model._meta.label_lower
    if label_lower in _EXCLUDED_MODELS:
        return

    htype = getattr(history_instance, 'history_type', '')
    action = {'+': 'created', '~': 'updated', '-': 'deleted'}.get(htype)
    if action is None:
        return

    changes = []
    if action == 'updated':
        prev = getattr(history_instance, 'prev_record', None)
        if prev is not None:
            delta = history_instance.diff_against(prev)
            for ch in delta.changes:
                if ch.field in _SKIP_UPDATE_FIELDS:
                    continue
                if label_lower == 'core.user' and ch.field == 'last_login':
                    continue
                changes.append({
                    'field': ch.field,
                    'label': _field_label(model, ch.field),
                    'old': _format_value(model, ch.field, ch.old, empty_dash=True),
                    'new': _format_value(model, ch.field, ch.new, empty_dash=True),
                })
        if not changes:
            return
        preview = ', '.join(
            f"{c['label']} ({c['old']} → {c['new']})" for c in changes[:4]
        )
        if len(changes) > 4:
            preview += f' (+{len(changes) - 4} more)'
        summary = f'Updated {preview}'
    elif action == 'created':
        changes = _snapshot_fields(model, instance, is_delete=False)
        summary = f'Created {model._meta.verbose_name}'
    else:
        changes = _snapshot_fields(model, history_instance, is_delete=True)
        summary = f'Deleted {model._meta.verbose_name}'

    try:
        obj_repr = str(instance)
    except Exception:
        obj_repr = f'#{getattr(instance, "pk", "")}'

    model_verbose = str(model._meta.verbose_name)
    model_verbose = model_verbose[:1].upper() + model_verbose[1:]

    record_audit_event(
        action=action,
        actor=history_user,
        app_label=model._meta.app_label,
        model_name=model._meta.model_name,
        model_label=model_verbose,
        object_id=str(getattr(instance, 'pk', '') or ''),
        object_repr=obj_repr,
        record_department=_resolve_record_department(instance),
        organization=getattr(instance, 'organization', None),
        changes=changes,
        summary=summary,
    )


@receiver(user_logged_in)
def capture_user_login(sender, request, user, **kwargs):
    record_audit_event(
        action='login',
        actor=user,
        app_label='auth',
        model_name='session',
        model_label='Authentication',
        object_id=str(getattr(user, 'pk', '') or ''),
        object_repr=getattr(user, 'username', ''),
        record_department=getattr(getattr(user, 'department', None), 'name', '') or '',
        summary=f'{getattr(user, "username", "user")} signed in successfully.',
        request=request,
    )


@receiver(user_logged_out)
def capture_user_logout(sender, request, user, **kwargs):
    if user is None:
        return
    record_audit_event(
        action='logout',
        actor=user,
        app_label='auth',
        model_name='session',
        model_label='Authentication',
        object_id=str(getattr(user, 'pk', '') or ''),
        object_repr=getattr(user, 'username', ''),
        record_department=getattr(getattr(user, 'department', None), 'name', '') or '',
        summary=f'{getattr(user, "username", "user")} signed out.',
        request=request,
    )


@receiver(user_login_failed)
def capture_user_login_failed(sender, credentials, request=None, **kwargs):
    attempted = (credentials or {}).get('username') or 'unknown'
    record_audit_event(
        action='login_failed',
        actor=None,
        actor_username=str(attempted)[:150],
        actor_role='Anonymous',
        app_label='auth',
        model_name='session',
        model_label='Authentication',
        object_repr=str(attempted)[:300],
        summary=f'Failed login attempt for username "{str(attempted)[:150]}".',
        request=request,
    )
