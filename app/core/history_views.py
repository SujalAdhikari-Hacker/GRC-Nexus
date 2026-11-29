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

from core.mixins import SuperuserOnlyMixin, csv_safe
from core.models import Organization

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
    raw_org = (request.GET.get('org') or '').strip()
    selected_org = ''
    if raw_org:
        selected_org = str(positive_int(raw_org, 'org'))
    q = search_query(request.GET.get('q', ''))
    date_from = _parse_iso_date(request.GET.get('from', ''))
    date_to = _parse_iso_date(request.GET.get('to', ''))

    qs = AuditLog.objects.select_related('actor', 'organization')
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
    if selected_org:
        qs = qs.filter(organization_id=int(selected_org))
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
        'org_choices': list(Organization.objects.order_by('name').values_list('pk', 'name')),
        'search_query': q,
        'date_from': date_from.isoformat() if date_from else '',
        'date_to': date_to.isoformat() if date_to else '',
    }
    return qs, filters


class HistoryListView(SuperuserOnlyMixin, ListView):
    """Superadmin-only forensic audit log showing WHO, WHAT, WHERE, HOW, and WHEN."""

    model = AuditLog
    template_name = 'core/history_list.html'
    context_object_name = 'entries'
    paginate_by = 40

    def get_queryset(self):
        qs, self._filter_ctx = _filtered_audit_queryset(self.request)
        return qs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        log_path, jsonl_path = get_audit_log_paths()
        actor_choices = list(
            AuditLog.objects.exclude(actor_username='')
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
            'total_events': AuditLog.objects.count(),
            'today_events': AuditLog.objects.filter(timestamp__date=today).count(),
            'change_events': AuditLog.objects.filter(
                action__in=('created', 'updated', 'deleted')
            ).count(),
            'security_events': AuditLog.objects.filter(
                action__in=(
                    'login', 'logout', 'login_failed',
                    'password_reset', 'sessions_revoked',
                )
            ).count(),
            'log_file_path': str(log_path),
            'jsonl_file_path': str(jsonl_path),
            'log_file_exists': log_path.exists(),
            'jsonl_file_exists': jsonl_path.exists(),
        })
        return ctx


class HistoryExportView(SuperuserOnlyMixin, View):
    """Superadmin-only download of filtered CSV or raw .log / .jsonl audit log files."""

    def get(self, request, *args, **kwargs):
        fmt = choice(
            (request.GET.get('format') or 'csv').lower(),
            {'csv', 'log', 'jsonl'},
            'format',
        )
        log_path, jsonl_path = get_audit_log_paths()

        if fmt == 'log':
            if log_path.exists():
                resp = FileResponse(
                    open(log_path, 'rb'),
                    content_type='text/plain; charset=utf-8',
                    as_attachment=True,
                    filename='grc_audit_trail.log',
                )
                return resp
            qs, _ = _filtered_audit_queryset(request)
            lines = '\n'.join(format_audit_log_line(e) for e in qs[:5000])
            resp = HttpResponse(lines, content_type='text/plain; charset=utf-8')
            resp['Content-Disposition'] = 'attachment; filename="grc_audit_trail.log"'
            return resp

        if fmt == 'jsonl':
            if jsonl_path.exists():
                resp = FileResponse(
                    open(jsonl_path, 'rb'),
                    content_type='application/x-ndjson; charset=utf-8',
                    as_attachment=True,
                    filename='grc_audit_trail.jsonl',
                )
                return resp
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
