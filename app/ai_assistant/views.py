"""Django views for the GRC Nexus AI Co-Pilot workspace."""
from __future__ import annotations

import json

from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST
from django.views.generic import TemplateView

from core.audit_log import record_audit_event
from core.input_validation import InvalidInput, boolean, choice, integer, text
from core.models import Department
from risks.models import Risk, RiskCategory
from risks.services import recalculate_risk

from .client import ai_chat, ai_evaluate_risk, ai_health, ai_policies, ai_reload_kb
from .context_builder import build_tenant_grc_context

PRESET_PROMPTS = [
    {
        'title': 'Organization Posture Summary',
        'category': 'Live GRC Metrics',
        'prompt': 'Summarize our current security posture, open vulnerabilities, and active risks.',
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
        active_org = getattr(self.request, 'organization', None)
        ctx['ai_health'] = ai_health()
        ctx['ai_policies'] = ai_policies()
        ctx['grc_context'] = build_tenant_grc_context(self.request.user, organization=active_org)
        ctx['preset_prompts'] = PRESET_PROMPTS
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

    active_org = getattr(request, 'organization', None)
    grc_context = build_tenant_grc_context(request.user, organization=active_org)
    res = ai_chat(message, history=history, grc_context=grc_context)
    if not res.get('ok'):
        return JsonResponse({'ok': False, 'error': res.get('error', 'AI engine offline.')}, status=503)

    return JsonResponse({'ok': True, 'data': res['data'], 'grc_context': grc_context})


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
    return Department.objects.order_by('id').first()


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

    active_org = getattr(request, 'organization', None)
    dept = _resolve_risk_department(request.user, active_org)
    if dept is None:
        return JsonResponse(
            {'ok': False, 'error': 'No target department available for your account.'},
            status=400,
        )

    category, _ = RiskCategory.objects.get_or_create(
        name='Information Security',
        defaults={'description': 'Security risks staged via AI Co-Pilot or scanners'},
    )
    risk = Risk.objects.create(
        title=title,
        description=description,
        category=category,
        owner_dept=dept,
        organization=active_org or dept.organization,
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
        organization=active_org,
        summary=f'{request.user.username} staged AI-recommended risk "{risk.title}".',
        request=request,
    )

    return JsonResponse({
        'ok': True,
        'risk_id': risk.pk,
        'title': risk.title,
        'risk_url': reverse('risks:detail', kwargs={'pk': risk.pk}),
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
