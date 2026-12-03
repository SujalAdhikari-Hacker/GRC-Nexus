"""Superadmin-only forensic Audit Log viewer & exports (CSV / .log / .jsonl)."""
from __future__ import annotations

import csv
import datetime

from django.db.models import Q
from django.http import FileResponse, HttpResponse
from django.utils import timezone
from django.views import View
from django.views.generic import ListView

import simple_history.models as _shm

from core.mixins import OrgAdminOnlyMixin, csv_safe
from core.models import Organization
from core.tenancy import resolve_user_active_organization

from .audit_log import (
    AuditLog,
    format_audit_jsonl_line,
    format_audit_log_line,
    get_audit_log_paths,
)
from .input_validation import choice, positive_int, search_query

_EXCLUDED = {
    'core_notification',
    'core_userpreference',
    'core_auditlog',
}

_LEGACY_TYPE_MAP = {
    '+': 'created',
    '~': 'updated',
    '-': 'deleted',
}


def source_models():
    """Tracked business models in viewer-friendly order."""
    out = []
    for key, model in _shm.registered_models.items():
        if key in _EXCLUDED:
            continue
        out.append(model)
    return sorted(out, key=lambda m: m._meta.verbose_name_plural.lower())


def _parse_iso_date(raw: str) -> datetime.date | None:
    raw = (raw or '').strip()
    if not raw:
        return None
    try:
        return datetime.date.fromisoformat(raw)
    except ValueError:
        return None


def _audit_model_choices():
    choices_list = [('auth', 'Authentication & Sessions')]
    for model in source_models():
        choices_list.append((
            f'{model._meta.app_label}.{model._meta.model_name}',
            str(model._meta.verbose_name_plural),
        ))
    return choices_list


def _filtered_audit_queryset(request):
    model_choices = _audit_model_choices()
    model_values = {v for v, _ in model_choices}
    action_values = {code for code, _ in AuditLog.ACTION_CHOICES}
    source_values = {code for code, _ in AuditLog.SOURCE_CHOICES}

    selected_model = choice(
        request.GET.get('model'), model_values, 'model', allow_blank=True,
    )
    raw_action = (request.GET.get('action') or '').strip()
    if not raw_action and request.GET.get('type'):
        raw_action = _LEGACY_TYPE_MAP.get(request.GET.get('type'), '')
    selected_action = choice(raw_action, action_values, 'action', allow_blank=True)
    selected_source = choice(
        request.GET.get('source'), source_values, 'source', allow_blank=True,
    )
    selected_actor = search_query(request.GET.get('actor', ''))[:150]
    active_org = resolve_user_active_organization(
        request.user, organization=getattr(request, 'organization', None)
    )
    selected_org = str(active_org.pk) if active_org is not None else ''
    q = search_query(request.GET.get('q', ''))
    date_from = _parse_iso_date(request.GET.get('from', ''))
    date_to = _parse_iso_date(request.GET.get('to', ''))

    if active_org is None:
        qs = AuditLog.objects.none()
    else:
        qs = AuditLog.objects.select_related('actor', 'organization').filter(organization=active_org)
    if selected_model:
        if selected_model == 'auth':
            qs = qs.filter(app_label='auth')
        else:
            app_lbl, mdl_name = selected_model.split('.', 1)
            qs = qs.filter(app_label=app_lbl, model_name=mdl_name)
    if selected_action:
        qs = qs.filter(action=selected_action)
    if selected_source:
        qs = qs.filter(source=selected_source)
    if selected_actor:
        qs = qs.filter(actor_username=selected_actor)
    if date_from:
        qs = qs.filter(timestamp__date__gte=date_from)
    if date_to:
        qs = qs.filter(timestamp__date__lte=date_to)
    if q:
        qs = qs.filter(
            Q(object_repr__icontains=q)
            | Q(actor_username__icontains=q)
            | Q(actor_full_name__icontains=q)
            | Q(model_label__icontains=q)
            | Q(path__icontains=q)
            | Q(ip_address__icontains=q)
            | Q(request_id__icontains=q)
            | Q(summary__icontains=q)
            | Q(organization_name__icontains=q)
            | Q(record_department__icontains=q)
        )

    filters = {
        'model_choices': model_choices,
        'selected_model': selected_model,
        'selected_action': selected_action,
        'selected_source': selected_source,
        'selected_actor': selected_actor,
        'selected_org': selected_org,
        'org_choices': [(active_org.pk, active_org.name)] if active_org is not None else [],
        'search_query': q,
        'date_from': date_from.isoformat() if date_from else '',
        'date_to': date_to.isoformat() if date_to else '',
    }
    return qs, filters


class HistoryListView(OrgAdminOnlyMixin, ListView):
    """Organization-Admin-only forensic audit log scoped strictly to the active organization."""

    model = AuditLog
    template_name = 'core/history_list.html'
    context_object_name = 'entries'
    paginate_by = 40

    def get_queryset(self):
        qs, self._filter_ctx = _filtered_audit_queryset(self.request)
        return qs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        active_org = resolve_user_active_organization(
            self.request.user, organization=getattr(self.request, 'organization', None)
        )
        base_logs = (
            AuditLog.objects.filter(organization=active_org)
            if active_org is not None
            else AuditLog.objects.none()
        )
        actor_choices = list(
            base_logs.exclude(actor_username='')
            .values_list('actor_username', flat=True)
            .distinct()
            .order_by('actor_username')
        )
        today = timezone.localdate()
        ctx.update(self._filter_ctx)
        ctx.update({
            'action_choices': AuditLog.ACTION_CHOICES,
            'source_choices': AuditLog.SOURCE_CHOICES,
            'actor_choices': actor_choices,
            'total_events': base_logs.count(),
            'today_events': base_logs.filter(timestamp__date=today).count(),
            'change_events': base_logs.filter(
                action__in=('created', 'updated', 'deleted')
            ).count(),
            'security_events': base_logs.filter(
                action__in=(
                    'login', 'logout', 'login_failed',
                    'password_reset', 'sessions_revoked',
                )
            ).count(),
            'log_file_path': '',
            'jsonl_file_path': '',
            'log_file_exists': False,
            'jsonl_file_exists': False,
        })
        return ctx


class HistoryExportView(OrgAdminOnlyMixin, View):
    """Organization-Admin-only download of org-scoped CSV / .log / .jsonl audit logs."""

    def get(self, request, *args, **kwargs):
        fmt = choice(
            (request.GET.get('format') or 'csv').lower(),
            {'csv', 'log', 'jsonl'},
            'format',
        )

        if fmt == 'log':
            qs, _ = _filtered_audit_queryset(request)
            lines = '\n'.join(format_audit_log_line(e) for e in qs[:5000])
            resp = HttpResponse(lines, content_type='text/plain; charset=utf-8')
            resp['Content-Disposition'] = 'attachment; filename="grc_audit_trail.log"'
            return resp

        if fmt == 'jsonl':
            qs, _ = _filtered_audit_queryset(request)
            lines = '\n'.join(format_audit_jsonl_line(e) for e in qs[:5000])
            resp = HttpResponse(lines, content_type='application/x-ndjson; charset=utf-8')
            resp['Content-Disposition'] = 'attachment; filename="grc_audit_trail.jsonl"'
            return resp

        qs, _ = _filtered_audit_queryset(request)
        resp = HttpResponse(content_type='text/csv; charset=utf-8')
        resp['Content-Disposition'] = 'attachment; filename="grc_audit_logs.csv"'
        writer = csv.writer(resp)
        writer.writerow([
            'Timestamp', 'Action', 'Who (Username)', 'Full Name', 'Role',
            'Organization', 'Actor Department', 'Register', 'Object ID', 'Record',
            'Record Department', 'Field Changes', 'Summary',
            'HTTP Method', 'Path', 'Source', 'IP Address', 'Client', 'Request ID',
        ])
        for e in qs[:10000]:
            changes_txt = '; '.join(
                f"{c.get('label') or c.get('field')}: {c.get('old', '')} -> {c.get('new', '')}"
                for c in (e.changes or [])
            )
            writer.writerow([
                csv_safe(timezone.localtime(e.timestamp).strftime('%Y-%m-%d %H:%M:%S %Z')),
                csv_safe(e.get_action_display()),
                csv_safe(e.actor_username or 'system'),
                csv_safe(e.actor_full_name),
                csv_safe(e.actor_role),
                csv_safe(e.organization_name),
                csv_safe(e.actor_department),
                csv_safe(e.model_label),
                csv_safe(e.object_id),
                csv_safe(e.object_repr),
                csv_safe(e.record_department),
                csv_safe(changes_txt),
                csv_safe(e.summary),
                csv_safe(e.http_method),
                csv_safe(e.path),
                csv_safe(e.get_source_display()),
                csv_safe(e.ip_address),
                csv_safe(e.short_user_agent),
                csv_safe(e.request_id),
            ])
        return resp
