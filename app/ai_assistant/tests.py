"""Tests for GRC Nexus AI Co-Pilot integration, tenant isolation, risk staging, and RBAC."""
from unittest.mock import patch

from django.test import TestCase
from django.urls import reverse

from assets.models import Asset
from core.audit_log import AuditLog
from core.models import Department, Organization, OrganizationMember, User
from risks.models import Risk


class AIAssistantTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org_a = Organization.objects.create(name='AI Org Alpha', industry='FinTech')
        cls.org_b = Organization.objects.create(name='AI Org Beta', industry='Healthcare')
        cls.dept_a = Department.objects.create(name='Alpha IT', organization=cls.org_a)
        cls.dept_b = Department.objects.create(name='Beta IT', organization=cls.org_b)

        cls.password = 'Strong-AI-Password-2026!'
        cls.superadmin = User.objects.create_user(
            username='ai_superadmin', password=cls.password, role=User.ROLE_SUPERADMIN, is_superuser=True, is_staff=True,
        )
        cls.lead_auditor = User.objects.create_user(
            username='ai_auditor', password=cls.password, role=User.ROLE_LEAD_AUDITOR, department=cls.dept_a,
        )
        OrganizationMember.objects.create(user=cls.lead_auditor, organization=cls.org_a, role_in_org=User.ROLE_LEAD_AUDITOR)
        cls.compliance_officer = User.objects.create_user(
            username='ai_co', password=cls.password, role=User.ROLE_COMPLIANCE_OFFICER, department=cls.dept_a,
        )
        OrganizationMember.objects.create(user=cls.compliance_officer, organization=cls.org_a, role_in_org=User.ROLE_COMPLIANCE_OFFICER)

        Asset.objects.create(
            name='Alpha Payment API',
            description='Primary external payment API cluster.',
            owner_dept=cls.dept_a,
            organization=cls.org_a,
            criticality=4,
        )
        Asset.objects.create(
            name='Beta Patient DB',
            description='Healthcare clinical patient database.',
            owner_dept=cls.dept_b,
            organization=cls.org_b,
            criticality=4,
        )

    def test_anonymous_redirected_and_authenticated_users_can_open_ai_copilot(self):
        url = reverse('ai_assistant:index')
        self.assertEqual(self.client.get(url).status_code, 302)

        for acct in (self.superadmin, self.lead_auditor, self.compliance_officer):
            self.client.force_login(acct)
            with patch('ai_assistant.views.ai_health', return_value={'online': True, 'kb_ready': True, 'chunk_count': 1000}), \
                 patch('ai_assistant.views.ai_policies', return_value=[]):
                resp = self.client.get(url)
                self.assertEqual(resp.status_code, 200)
                self.assertContains(resp, 'GRC Nexus AI Co-Pilot')
                self.assertContains(resp, 'AI Co-Pilot')

    def test_chat_passes_tenant_scoped_context_and_handles_offline_gracefully(self):
        self.client.force_login(self.lead_auditor)
        session = self.client.session
        session['active_organization_id'] = self.org_a.pk
        session.save()

        mock_reply = {
            'ok': True,
            'data': {
                'reply': 'ISO 27001 A.8.8 requires timely technical vulnerability remediation.',
                'intent': 'policy_query',
                'citations': [{'citation': '[ISO-27001 §A.8.8]', 'content': 'Manage technical vulnerabilities.'}],
                'risk_score': None,
                'risk_register_draft': None,
            },
        }
        with patch('ai_assistant.views.ai_chat', return_value=mock_reply) as mocked_chat:
            resp = self.client.post(
                reverse('ai_assistant:chat'),
                {'message': 'What does ISO 27001 require for vulnerabilities?'},
            )
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertTrue(body['ok'])
            passed_ctx = mocked_chat.call_args.kwargs['grc_context']
            self.assertEqual(passed_ctx['organization_name'], 'AI Org Alpha')
            self.assertEqual(passed_ctx['assets_count'], 1)  # Beta's asset never leaks into Alpha

        with patch('ai_assistant.views.ai_chat', return_value={'ok': False, 'error': 'Offline'}):
            resp_off = self.client.post(reverse('ai_assistant:chat'), {'message': 'Hello'})
            self.assertEqual(resp_off.status_code, 503)
            self.assertFalse(resp_off.json()['ok'])

    def test_risk_evaluate_validation_and_proxy(self):
        self.client.force_login(self.compliance_officer)
        bad = self.client.post(
            reverse('ai_assistant:risk_evaluate'),
            {'confidentiality': '99', 'integrity': '4', 'availability': '3', 'likelihood': '4'},
        )
        self.assertEqual(bad.status_code, 400)

        mock_eval = {'ok': True, 'data': {'risk_score': 20, 'risk_band': 'CRITICAL', 'sla_days': 7, 'impact_overall': 5, 'likelihood': 4, 'formula': 'Impact x Likelihood'}}
        with patch('ai_assistant.views.ai_evaluate_risk', return_value=mock_eval):
            ok = self.client.post(
                reverse('ai_assistant:risk_evaluate'),
                {'confidentiality': '5', 'integrity': '4', 'availability': '3', 'likelihood': '3', 'is_internet_facing': '1', 'is_customer_data': '0'},
            )
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(ok.json()['data']['risk_band'], 'CRITICAL')

    def test_stage_risk_creates_tenant_scoped_risk_and_kb_reload_rbac(self):
        self.client.force_login(self.lead_auditor)
        session = self.client.session
        session['active_organization_id'] = self.org_a.pk
        session.save()

        stage_resp = self.client.post(
            reverse('ai_assistant:stage_risk'),
            {
                'title': 'SQL Injection on Payment API',
                'description': 'Flagged during AI triage.',
                'likelihood': '4',
                'impact': '5',
                'treatment_strategy': 'mitigate',
            },
        )
        self.assertEqual(stage_resp.status_code, 200)
        payload = stage_resp.json()
        self.assertTrue(payload['ok'])
        created_risk = Risk.objects.get(pk=payload['risk_id'])
        self.assertEqual(created_risk.organization_id, self.org_a.pk)
        self.assertEqual(created_risk.inherent_score, 20)

        # Non-superadmin cannot trigger KB reload
        reload_denied = self.client.post(reverse('ai_assistant:kb_reload'))
        self.assertEqual(reload_denied.status_code, 403)

        # Superadmin can reload KB cleanly
        self.client.force_login(self.superadmin)
        with patch('ai_assistant.views.ai_reload_kb', return_value={'ok': True, 'data': {'chunk_count': 1066}}):
            reload_ok = self.client.post(reverse('ai_assistant:kb_reload'))
            self.assertEqual(reload_ok.status_code, 200)
            self.assertEqual(reload_ok.json()['data']['chunk_count'], 1066)
            self.assertTrue(AuditLog.objects.filter(app_label='ai_assistant', model_name='knowledgebase').exists())
