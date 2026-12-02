"""Django views for the GRC Nexus AI Co-Pilot workspace."""
from __future__ import annotations

import json
import secrets

from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.validators import validate_ipv46_address
from django.http import JsonResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST
from django.views.generic import TemplateView

from assets.models import Asset, AssetCategory
from controls.models import Control
from core.audit_log import record_audit_event
from core.input_validation import InvalidInput, boolean, choice, integer, text
from core.models import Department
from incidents.models import Incident
from policies.models import Policy
from risks.models import Risk, RiskCategory
from risks.services import recalculate_risk
from tickets.models import Ticket
from vendors.models import Vendor

from core.tenancy import (
    get_or_create_org_category,
    resolve_user_active_organization,
    user_can_access_organization,
)

from .client import ai_chat, ai_evaluate_risk, ai_health, ai_policies, ai_reload_kb
from .context_builder import allowed_ai_action_entities, build_tenant_grc_context
from .models import AIChatMessage


def _resolved_ai_org(request):
    return resolve_user_active_organization(
        request.user, organization=getattr(request, 'organization', None)
    )


def _stamp_message_action(user, raw_message_id, key, value):
    try:
        mid = int(raw_message_id)
    except (TypeError, ValueError):
        return
    msg = AIChatMessage.objects.filter(pk=mid, user=user).first()
    if msg is None:
        return
    payload = dict(msg.payload or {})
    payload[key] = value
    msg.payload = payload
    msg.save(update_fields=['payload'])

PRESET_PROMPTS = [
    {
        'title': 'Organization Posture Summary',
        'category': 'Live GRC Metrics',
        'prompt': 'Summarize our current security posture, open vulnerabilities, and active risks.',
    },
    {
        'title': 'Add a Test Asset',
        'category': 'Workspace Action (1-Click)',
        'prompt': 'Add a test asset named Web Server Test-01 in test environment',
    },
    {
        'title': 'SQL Injection & Customer PII Triage',
        'category': 'AppSec / Risk Scoring',
        'prompt': 'We found an SQL injection vulnerability on a public API handling customer PII data. Calculate the risk score, SLA, and draft a Risk Register entry.',
    },
    {
        'title': 'Critical Vulnerability SLA Guidance',
        'category': 'ISO 27001 / NIST CSF',
        'prompt': 'What do ISO 27001, CIS v8, and NIST CSF 2.0 require for vulnerability management and remediation timelines?',
    },
    {
        'title': 'Unauthenticated Database Exposure',
        'category': 'Infrastructure Security',
        'prompt': 'An internal MongoDB database instance was found exposed without authentication during an Nmap scan. Assess the risk and recommend controls.',
    },
]


class AIAssistantView(LoginRequiredMixin, TemplateView):
    template_name = 'ai_assistant/assistant.html'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        active_org = _resolved_ai_org(self.request)
        saved = list(
            AIChatMessage.objects.filter(
                user=self.request.user,
                organization=active_org,
            ).order_by('-created_at', '-pk')[:60]
        )
        saved.reverse()
        ctx['ai_health'] = ai_health()
        ctx['ai_policies'] = ai_policies()
        ctx['grc_context'] = build_tenant_grc_context(self.request.user, organization=active_org)
        ctx['preset_prompts'] = PRESET_PROMPTS
        ctx['initial_messages'] = [
            {
                'id': m.pk,
                'role': m.role,
                'content': m.content,
                'intent': m.intent,
                'payload': m.payload or {},
            }
            for m in saved
        ]
        return ctx


@login_required
def ai_health_view(request):
    return JsonResponse(ai_health())


@login_required
@require_POST
def ai_chat_view(request):
    try:
        message = text(request.POST.get('message', ''), 'message', 10000, allow_blank=False, strip=True)
        raw_history = text(request.POST.get('history_json', '[]'), 'history_json', 60000, allow_blank=True)
    except InvalidInput as exc:
        return JsonResponse({'ok': False, 'error': str(exc)}, status=400)

    active_org = _resolved_ai_org(request)
    saved_turns = list(
        AIChatMessage.objects.filter(
            user=request.user,
            organization=active_org,
        ).order_by('-created_at', '-pk')[:12]
    )
    saved_turns.reverse()
    if saved_turns:
        history = [
            {'role': m.role, 'content': m.content[:4000]}
            for m in saved_turns
            if m.role in ('user', 'assistant') and m.content.strip()
        ]
    else:
        history = []
        if raw_history:
            try:
                parsed = json.loads(raw_history)
                if isinstance(parsed, list):
                    for item in parsed[-12:]:
                        if isinstance(item, dict) and item.get('role') in ('user', 'assistant'):
                            content = str(item.get('content', ''))[:4000].strip()
                            if content:
                                history.append({'role': item['role'], 'content': content})
            except (ValueError, TypeError):
                history = []

    grc_context = build_tenant_grc_context(request.user, organization=active_org)
    res = ai_chat(message, history=history, grc_context=grc_context)
    if not res.get('ok'):
        return JsonResponse({'ok': False, 'error': res.get('error', 'AI engine offline.')}, status=503)

    data = res['data'] or {}
    AIChatMessage.objects.create(
        user=request.user,
        organization=active_org,
        role=AIChatMessage.ROLE_USER,
        content=message,
        intent='user',
    )
    msg_payload = {}
    for key in ('citations', 'risk_score', 'risk_register_draft', 'workspace_action'):
        if data.get(key) is not None:
            msg_payload[key] = data[key]
    assistant_msg = AIChatMessage.objects.create(
        user=request.user,
        organization=active_org,
        role=AIChatMessage.ROLE_ASSISTANT,
        content=data.get('reply', ''),
        intent=data.get('intent', ''),
        payload=msg_payload,
    )

    return JsonResponse({
        'ok': True,
        'message_id': assistant_msg.pk,
        'data': data,
        'grc_context': grc_context,
    })


@login_required
@require_POST
def ai_clear_chat_view(request):
    active_org = _resolved_ai_org(request)
    deleted, _ = AIChatMessage.objects.filter(
        user=request.user,
        organization=active_org,
    ).delete()
    return JsonResponse({'ok': True, 'deleted': deleted})


@login_required
@require_POST
def ai_risk_evaluate_view(request):
    try:
        c = integer(request.POST.get('confidentiality'), 'confidentiality', minimum=1, maximum=5)
        i = integer(request.POST.get('integrity'), 'integrity', minimum=1, maximum=5)
        a = integer(request.POST.get('availability'), 'availability', minimum=1, maximum=5)
        likelihood = integer(request.POST.get('likelihood'), 'likelihood', minimum=1, maximum=5)
        internet_facing = boolean(request.POST.get('is_internet_facing'), 'is_internet_facing', default=False)
        customer_data = boolean(request.POST.get('is_customer_data'), 'is_customer_data', default=False)
    except InvalidInput as exc:
        return JsonResponse({'ok': False, 'error': str(exc)}, status=400)

    res = ai_evaluate_risk(
        confidentiality=c,
        integrity=i,
        availability=a,
        likelihood=likelihood,
        is_internet_facing=internet_facing,
        is_customer_data=customer_data,
    )
    if not res.get('ok'):
        return JsonResponse({'ok': False, 'error': res.get('error')}, status=503)
    return JsonResponse({'ok': True, 'data': res['data']})


def _resolve_risk_department(user, organization):
    user_dept = getattr(user, 'department', None)
    if user_dept is not None:
        if organization is None or user_dept.organization_id in (None, organization.pk):
            return user_dept
    if organization is not None:
        return organization.get_default_department()
    if getattr(user, 'is_superuser', False):
        return Department.objects.order_by('id').first()
    return None


@login_required
@require_POST
def ai_stage_risk_view(request):
    try:
        title = text(request.POST.get('title', ''), 'title', 300, allow_blank=False, strip=True)
        description = text(request.POST.get('description', ''), 'description', 4000, allow_blank=True, strip=True)
        likelihood = integer(request.POST.get('likelihood', '3'), 'likelihood', minimum=1, maximum=5)
        impact = integer(request.POST.get('impact', '3'), 'impact', minimum=1, maximum=5)
        treatment = choice(
            request.POST.get('treatment_strategy', 'mitigate'),
            {k for k, _ in Risk.TREATMENT_CHOICES},
            'treatment_strategy',
            default='mitigate',
        )
    except InvalidInput as exc:
        return JsonResponse({'ok': False, 'error': str(exc)}, status=400)

    active_org = _resolved_ai_org(request)
    if 'risk' not in allowed_ai_action_entities(request.user, organization=active_org):
        raise PermissionDenied('Your account role does not allow staging risks.')
    dept = _resolve_risk_department(request.user, active_org)
    if dept is None:
        return JsonResponse(
            {'ok': False, 'error': 'No target department available for your account.'},
            status=400,
        )
    target_org = active_org or dept.organization
    if target_org is not None and not user_can_access_organization(request.user, target_org):
        raise PermissionDenied('You do not have access to this organization.')

    category, _ = get_or_create_org_category(
        RiskCategory,
        'Information Security',
        organization=target_org,
        description='Security risks staged via AI Co-Pilot or scanners',
    )
    risk = Risk.objects.create(
        title=title,
        description=description,
        category=category,
        owner_dept=dept,
        organization=target_org,
        owner_user=request.user,
        likelihood=likelihood,
        impact=impact,
        treatment_strategy=treatment,
        status='identified',
        identified_date=timezone.localdate(),
        created_by=request.user,
        updated_by=request.user,
    )
    recalculate_risk(risk)

    record_audit_event(
        action='created',
        actor=request.user,
        app_label='risks',
        model_name='risk',
        model_label='Risk',
        object_id=str(risk.pk),
        object_repr=risk.title,
        record_department=dept.name,
        organization=target_org,
        summary=f'{request.user.username} staged AI-recommended risk "{risk.title}".',
        request=request,
    )
    risk_url = reverse('risks:detail', kwargs={'pk': risk.pk})
    _stamp_message_action(
        request.user,
        request.POST.get('message_id'),
        'staged_risk',
        {'risk_id': risk.pk, 'risk_url': risk_url},
    )

    return JsonResponse({
        'ok': True,
        'risk_id': risk.pk,
        'title': risk.title,
        'risk_url': risk_url,
    })


@login_required
@require_POST
def ai_execute_action_view(request):
    """Execute a confirmed AI-prepared tenant-scoped GRC creation action."""
    try:
        entity_type = choice(
            request.POST.get('entity_type', ''),
            {'asset', 'risk', 'ticket', 'vendor', 'incident', 'control', 'policy'},
            'entity_type',
        )
    except InvalidInput as exc:
        return JsonResponse({'ok': False, 'error': str(exc)}, status=400)

    active_org = _resolved_ai_org(request)
    if entity_type not in allowed_ai_action_entities(request.user, organization=active_org):
        raise PermissionDenied(f'Your account role does not allow creating {entity_type} records.')

    dept = _resolve_risk_department(request.user, active_org)
    if dept is None:
        return JsonResponse(
            {'ok': False, 'error': 'No target department available for your account.'},
            status=400,
        )
    target_org = active_org or dept.organization
    if target_org is not None and not user_can_access_organization(request.user, target_org):
        raise PermissionDenied('You do not have access to this organization.')

    try:
        if entity_type == 'asset':
            name = text(request.POST.get('name', ''), 'name', 200, allow_blank=False, strip=True)
            asset_type = choice(
                request.POST.get('asset_type', 'hardware'),
                {k for k, _ in Asset.ASSET_TYPE_CHOICES},
                'asset_type',
                default='hardware',
            )
            environment = choice(
                request.POST.get('environment', 'test'),
                {k for k, _ in Asset.ENVIRONMENT_CHOICES},
                'environment',
                default='test',
            )
            criticality = integer(request.POST.get('criticality', '2'), 'criticality', minimum=1, maximum=4)
            ip_raw = text(request.POST.get('ip_address', ''), 'ip_address', 64, allow_blank=True, strip=True)
            ip_val = None
            if ip_raw:
                try:
                    validate_ipv46_address(ip_raw)
                    ip_val = ip_raw
                except ValidationError:
                    return JsonResponse({'ok': False, 'error': 'Invalid IPv4/IPv6 address.'}, status=400)
            hostname = text(request.POST.get('hostname', ''), 'hostname', 200, allow_blank=True, strip=True)
            description = text(request.POST.get('description', ''), 'description', 2000, allow_blank=True, strip=True)
            category, _ = get_or_create_org_category(
                AssetCategory,
                'General',
                organization=target_org,
                description='General organizational assets',
            )
            obj = Asset.objects.create(
                name=name,
                hostname=hostname,
                ip_address=ip_val,
                asset_type=asset_type,
                environment=environment,
                criticality=criticality,
                description=description,
                category=category,
                owner_dept=dept,
                organization=target_org,
                owner_user=request.user,
                created_by=request.user,
                updated_by=request.user,
            )
            ref = obj.asset_id or f'AST-{obj.pk}'
            display_title = obj.name
            detail_url = reverse('assets:detail', kwargs={'pk': obj.pk})
            app_label, model_name, model_label = 'assets', 'asset', 'Asset'

        elif entity_type == 'risk':
            title = text(request.POST.get('title', ''), 'title', 300, allow_blank=False, strip=True)
            description = text(request.POST.get('description', ''), 'description', 4000, allow_blank=True, strip=True)
            likelihood = integer(request.POST.get('likelihood', '3'), 'likelihood', minimum=1, maximum=5)
            impact = integer(request.POST.get('impact', '3'), 'impact', minimum=1, maximum=5)
            treatment = choice(
                request.POST.get('treatment_strategy', 'mitigate'),
                {k for k, _ in Risk.TREATMENT_CHOICES},
                'treatment_strategy',
                default='mitigate',
            )
            category, _ = get_or_create_org_category(
                RiskCategory,
                'Information Security',
                organization=target_org,
                description='Security risks staged via AI Co-Pilot or scanners',
            )
            obj = Risk.objects.create(
                title=title,
                description=description,
                category=category,
                owner_dept=dept,
                organization=target_org,
                owner_user=request.user,
                likelihood=likelihood,
                impact=impact,
                treatment_strategy=treatment,
                status='identified',
                identified_date=timezone.localdate(),
                created_by=request.user,
                updated_by=request.user,
            )
            recalculate_risk(obj)
            ref = f'RSK-{obj.pk:04d}'
            display_title = obj.title
            detail_url = reverse('risks:detail', kwargs={'pk': obj.pk})
            app_label, model_name, model_label = 'risks', 'risk', 'Risk'

        elif entity_type == 'ticket':
            title = text(request.POST.get('title', ''), 'title', 300, allow_blank=False, strip=True)
            description = text(request.POST.get('description', ''), 'description', 4000, allow_blank=True, strip=True)
            priority = integer(request.POST.get('priority', '2'), 'priority', minimum=1, maximum=4)
            obj = Ticket.objects.create(
                title=title,
                description=description,
                source='manual',
                priority=priority,
                status='open',
                owner_dept=dept,
                organization=target_org,
                assigned_by=request.user,
                created_by=request.user,
                updated_by=request.user,
            )
            ref = obj.ticket_id or f'TKT-{obj.pk}'
            display_title = obj.title
            detail_url = reverse('tickets:detail', kwargs={'pk': obj.pk})
            app_label, model_name, model_label = 'tickets', 'ticket', 'Ticket'

        elif entity_type == 'vendor':
            name = text(request.POST.get('name', ''), 'name', 200, allow_blank=False, strip=True)
            service = choice(
                request.POST.get('service', 'saas'),
                {k for k, _ in Vendor.SERVICE_CHOICES},
                'service',
                default='saas',
            )
            tier = integer(request.POST.get('tier', '3'), 'tier', minimum=1, maximum=3)
            description = text(request.POST.get('description', ''), 'description', 2000, allow_blank=True, strip=True)
            obj = Vendor.objects.create(
                name=name,
                service=service,
                tier=tier,
                description=description,
                owner_dept=dept,
                organization=target_org,
                owner_user=request.user,
                created_by=request.user,
                updated_by=request.user,
            )
            ref = obj.vendor_id or f'VEN-{obj.pk}'
            display_title = obj.name
            detail_url = reverse('vendors:detail', kwargs={'pk': obj.pk})
            app_label, model_name, model_label = 'vendors', 'vendor', 'Vendor'

        elif entity_type == 'incident':
            title = text(request.POST.get('title', ''), 'title', 200, allow_blank=False, strip=True)
            description = text(request.POST.get('description', ''), 'description', 4000, allow_blank=True, strip=True)
            severity = choice(
                request.POST.get('severity', 'medium'),
                {k for k, _ in Incident.SEVERITY_CHOICES},
                'severity',
                default='medium',
            )
            incident_type = choice(
                request.POST.get('incident_type', 'other'),
                {k for k, _ in Incident.TYPE_CHOICES},
                'incident_type',
                default='other',
            )
            obj = Incident.objects.create(
                title=title,
                description=description or f'Logged via AI Co-Pilot: {title}',
                severity=severity,
                incident_type=incident_type,
                owner_dept=dept,
                organization=target_org,
                handler=request.user,
                detected_at=timezone.now(),
                created_by=request.user,
                updated_by=request.user,
            )
            ref = obj.reference
            display_title = obj.title
            detail_url = reverse('incidents:detail', kwargs={'pk': obj.pk})
            app_label, model_name, model_label = 'incidents', 'incident', 'Incident'

        elif entity_type == 'control':
            name = text(request.POST.get('name', ''), 'name', 300, allow_blank=False, strip=True)
            code = text(request.POST.get('code', ''), 'code', 50, allow_blank=True, strip=True)
            if not code:
                code = f'CTL-AI-{secrets.token_hex(2).upper()}'
            control_type = choice(
                request.POST.get('control_type', 'preventive'),
                {k for k, _ in Control.TYPE_CHOICES},
                'control_type',
                default='preventive',
            )
            description = text(request.POST.get('description', ''), 'description', 2000, allow_blank=True, strip=True)
            obj = Control.objects.create(
                name=name,
                code=code,
                control_type=control_type,
                description=description,
                owner_dept=dept,
                organization=target_org,
                owner_user=request.user,
                created_by=request.user,
                updated_by=request.user,
            )
            ref = obj.code
            display_title = obj.name
            detail_url = reverse('controls:detail', kwargs={'pk': obj.pk})
            app_label, model_name, model_label = 'controls', 'control', 'Control'

        else:  # policy
            title = text(request.POST.get('title', ''), 'title', 300, allow_blank=False, strip=True)
            code = text(request.POST.get('code', ''), 'code', 50, allow_blank=True, strip=True)
            if not code:
                code = f'POL-AI-{secrets.token_hex(2).upper()}'
            description = text(request.POST.get('description', ''), 'description', 2000, allow_blank=True, strip=True)
            obj = Policy.objects.create(
                title=title,
                code=code,
                description=description,
                owner_dept=dept,
                organization=target_org,
                created_by=request.user,
                updated_by=request.user,
            )
            ref = obj.code
            display_title = obj.title
            detail_url = reverse('policies:detail', kwargs={'pk': obj.pk})
            app_label, model_name, model_label = 'policies', 'policy', 'Policy'
    except InvalidInput as exc:
        return JsonResponse({'ok': False, 'error': str(exc)}, status=400)

    record_audit_event(
        action='created',
        actor=request.user,
        app_label=app_label,
        model_name=model_name,
        model_label=model_label,
        object_id=str(obj.pk),
        object_repr=display_title,
        record_department=dept.name,
        organization=target_org,
        summary=f'{request.user.username} created {model_label} "{display_title}" ({ref}) via AI Co-Pilot.',
        request=request,
    )

    _stamp_message_action(
        request.user,
        request.POST.get('message_id'),
        'executed_action',
        {'entity_type': entity_type, 'ref': ref, 'detail_url': detail_url},
    )
    updated_ctx = build_tenant_grc_context(request.user, organization=active_org)
    return JsonResponse({
        'ok': True,
        'entity_type': entity_type,
        'id': obj.pk,
        'ref': ref,
        'title': display_title,
        'detail_url': detail_url,
        'grc_context': updated_ctx,
    })


@login_required
@require_POST
def ai_kb_reload_view(request):
    if not getattr(request.user, 'is_superuser', False):
        raise PermissionDenied('Only Superadmins can trigger AI knowledge base re-indexing.')

    res = ai_reload_kb()
    if not res.get('ok'):
        return JsonResponse({'ok': False, 'error': res.get('error')}, status=503)

    record_audit_event(
        action='updated',
        actor=request.user,
        app_label='ai_assistant',
        model_name='knowledgebase',
        model_label='AI Knowledge Base',
        object_id='kb',
        object_repr='GRC Nexus AI Knowledge Base',
        summary=f'{request.user.username} re-indexed AI policy knowledge base.',
        request=request,
    )
    return JsonResponse({'ok': True, 'data': res['data']})
