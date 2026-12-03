"""Tests for GRC Nexus AI Co-Pilot integration, tenant isolation, risk staging, and RBAC."""
from unittest.mock import patch

from django.test import TestCase
from django.urls import reverse

from assets.models import Asset
from controls.models import Control
from core.audit_log import AuditLog
from core.models import Department, Organization, OrganizationMember, User
from core.notifications import Notification
from incidents.models import Incident
from policies.models import Policy
from risks.models import Risk
from tickets.models import Ticket
from vendors.models import Vendor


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
        cls.org_admin = User.objects.create_user(
            username='ai_org_admin', password=cls.password, role=User.ROLE_ORG_ADMIN, department=cls.dept_a, is_hod=True,
        )
        OrganizationMember.objects.create(user=cls.org_admin, organization=cls.org_a, role_in_org=User.ROLE_ORG_ADMIN)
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
        Notification.objects.create(
            owner_dept=cls.dept_a,
            organization=cls.org_a,
            kind='asset_needs_vendor',
            title='Alpha Payment API has no vendor assigned',
        )
        Notification.objects.create(
            owner_dept=cls.dept_b,
            organization=cls.org_b,
            kind='asset_needs_vendor',
            title='Beta Patient DB secret alert',
        )

    def test_anonymous_redirected_and_authenticated_users_can_open_ai_copilot(self):
        url = reverse('ai_assistant:index')
        self.assertEqual(self.client.get(url).status_code, 302)

        # Superadmin is strictly blocked from AI Co-Pilot (only Django Base / /platform/)
        self.client.force_login(self.superadmin)
        self.assertEqual(self.client.get(url).status_code, 403)

        for acct in (self.org_admin, self.lead_auditor, self.compliance_officer):
            self.client.force_login(acct)
            if acct is self.lead_auditor:
                session = self.client.session
                session['active_organization_id'] = self.org_a.pk
                session.save()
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
            self.assertGreaterEqual(passed_ctx['unread_notifications_count'], 1)
            self.assertTrue(any('Alpha Payment API' in n for n in passed_ctx['unread_notifications']))
            self.assertFalse(any('Beta' in n for n in passed_ctx['unread_notifications']))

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

        # Non-Org-Admins (including Lead Auditor & Superadmin) cannot trigger KB reload
        reload_denied = self.client.post(reverse('ai_assistant:kb_reload'))
        self.assertEqual(reload_denied.status_code, 403)
        self.client.force_login(self.superadmin)
        self.assertEqual(self.client.post(reverse('ai_assistant:kb_reload')).status_code, 403)

        # Organization Admin can reload KB cleanly
        self.client.force_login(self.org_admin)
        with patch('ai_assistant.views.ai_reload_kb', return_value={'ok': True, 'data': {'chunk_count': 1066}}):
            reload_ok = self.client.post(reverse('ai_assistant:kb_reload'))
            self.assertEqual(reload_ok.status_code, 200)
            self.assertEqual(reload_ok.json()['data']['chunk_count'], 1066)
            self.assertTrue(AuditLog.objects.filter(app_label='ai_assistant', model_name='knowledgebase').exists())

    def test_execute_action_creates_tenant_scoped_records_and_validates_inputs(self):
        self.client.force_login(self.lead_auditor)
        session = self.client.session
        session['active_organization_id'] = self.org_a.pk
        session.save()

        # 1. Create a test Asset in org_a
        resp_asset = self.client.post(
            reverse('ai_assistant:execute_action'),
            {
                'entity_type': 'asset',
                'name': 'Test Web Node',
                'asset_type': 'software',
                'environment': 'test',
                'criticality': '3',
                'ip_address': '10.10.20.5',
            },
        )
        self.assertEqual(resp_asset.status_code, 200)
        asset_data = resp_asset.json()
        self.assertTrue(asset_data['ok'])
        created_asset = Asset.objects.get(pk=asset_data['id'])
        self.assertEqual(created_asset.organization_id, self.org_a.pk)
        self.assertEqual(created_asset.environment, 'test')
        self.assertEqual(created_asset.ip_address, '10.10.20.5')
        self.assertEqual(asset_data['grc_context']['assets_count'], 2)
        self.assertTrue(any('Test Web Node' in a for a in asset_data['grc_context']['recent_assets']))
        self.assertTrue(AuditLog.objects.filter(app_label='assets', model_name='asset', object_id=str(created_asset.pk)).exists())

        # Beta Org cannot see Alpha's newly created asset in context
        self.assertEqual(Asset.objects.filter(organization=self.org_b).count(), 1)

        # 2. Invalid entity_type and invalid IP fail cleanly with HTTP 400
        self.assertEqual(
            self.client.post(reverse('ai_assistant:execute_action'), {'entity_type': 'unknown'}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                reverse('ai_assistant:execute_action'),
                {'entity_type': 'asset', 'name': 'Bad IP Asset', 'ip_address': 'not-an-ip'},
            ).status_code,
            400,
        )

        # 3. Create Ticket, Vendor, Incident, Control, Policy cleanly
        for payload, model_cls in [
            ({'entity_type': 'ticket', 'title': 'Patch Test Node', 'priority': '3'}, Ticket),
            ({'entity_type': 'vendor', 'name': 'Test Cloud Ltd', 'service': 'cloud', 'tier': '2'}, Vendor),
            ({'entity_type': 'incident', 'title': 'Suspicious Login Attempt', 'severity': 'high'}, Incident),
            ({'entity_type': 'control', 'name': 'MFA Enforcement Check', 'control_type': 'preventive'}, Control),
            ({'entity_type': 'policy', 'title': 'Test Data Handling Standard'}, Policy),
        ]:
            r = self.client.post(reverse('ai_assistant:execute_action'), payload)
            self.assertEqual(r.status_code, 200, msg=r.content)
            d = r.json()
            self.assertTrue(d['ok'])
            obj = model_cls.objects.get(pk=d['id'])
            self.assertEqual(obj.organization_id, self.org_a.pk)

    def test_chat_persists_per_user_and_per_organization(self):
        from ai_assistant.models import AIChatMessage

        # 1. Lead Auditor chats inside Org A
        self.client.force_login(self.lead_auditor)
        session = self.client.session
        session['active_organization_id'] = self.org_a.pk
        session.save()

        mock_reply_a = {
            'ok': True,
            'data': {
                'reply': 'Alpha private guidance.',
                'intent': 'policy_query',
                'citations': [{'citation': '[ISO-27001 §A.8.8]', 'content': 'Vuln remediation.'}],
            },
        }
        with patch('ai_assistant.views.ai_chat', return_value=mock_reply_a):
            r1 = self.client.post(reverse('ai_assistant:chat'), {'message': 'Alpha question'})
            self.assertEqual(r1.status_code, 200)
            self.assertTrue(r1.json()['message_id'])

        # Reloading /ai/ as Lead Auditor inside Org A restores the conversation
        with patch('ai_assistant.views.ai_health', return_value={'online': True, 'kb_ready': True, 'chunk_count': 1000}), \
             patch('ai_assistant.views.ai_policies', return_value=[]):
            page_a = self.client.get(reverse('ai_assistant:index'))
            self.assertContains(page_a, 'Alpha question')
            self.assertContains(page_a, 'Alpha private guidance.')

        # 2. Compliance Officer inside the SAME Org A NEVER sees Lead Auditor's chat
        self.client.force_login(self.compliance_officer)
        with patch('ai_assistant.views.ai_health', return_value={'online': True, 'kb_ready': True, 'chunk_count': 1000}), \
             patch('ai_assistant.views.ai_policies', return_value=[]):
            page_co = self.client.get(reverse('ai_assistant:index'))
            self.assertNotContains(page_co, 'Alpha question')
            self.assertNotContains(page_co, 'Alpha private guidance.')

        mock_reply_co = {'ok': True, 'data': {'reply': 'Officer private answer.', 'intent': 'policy_query', 'citations': []}}
        with patch('ai_assistant.views.ai_chat', return_value=mock_reply_co):
            self.client.post(reverse('ai_assistant:chat'), {'message': 'Officer question'})

        # Clearing Compliance Officer's chat leaves Lead Auditor's chat untouched
        clr = self.client.post(reverse('ai_assistant:clear_chat'))
        self.assertEqual(clr.status_code, 200)
        self.assertEqual(AIChatMessage.objects.filter(user=self.compliance_officer).count(), 0)
        self.assertEqual(AIChatMessage.objects.filter(user=self.lead_auditor, organization=self.org_a).count(), 2)

        # 3. Lead Auditor switching to Org B has a clean separate thread
        OrganizationMember.objects.create(
            user=self.lead_auditor, organization=self.org_b, role_in_org=User.ROLE_LEAD_AUDITOR,
        )
        self.client.force_login(self.lead_auditor)
        session = self.client.session
        session['active_organization_id'] = self.org_b.pk
        session.save()
        with patch('ai_assistant.views.ai_health', return_value={'online': True, 'kb_ready': True, 'chunk_count': 1000}), \
             patch('ai_assistant.views.ai_policies', return_value=[]):
            page_b = self.client.get(reverse('ai_assistant:index'))
            self.assertNotContains(page_b, 'Alpha question')

    def test_ai_context_and_actions_respect_logged_in_user_rbac(self):
        from vendors.models import Vendor
        from ai_assistant.context_builder import build_tenant_grc_context

        Vendor.objects.create(
            name='Alpha Secret Cloud Vendor',
            owner_dept=self.dept_a,
            organization=self.org_a,
        )

        # Compliance Officer gets Org A scope ONLY and restricted modules (Vendors/Vulns) hidden
        co_ctx = build_tenant_grc_context(self.compliance_officer, organization=self.org_a)
        self.assertEqual(co_ctx['organization_name'], 'AI Org Alpha')
        self.assertEqual(co_ctx['assets_count'], 1)
        self.assertIsNone(co_ctx['findings_open'])
        self.assertEqual(co_ctx['recent_vendors'], [])
        self.assertIn('vendors', co_ctx['restricted_modules'])
        self.assertNotIn('vendor', co_ctx['allowed_actions'])
        self.assertNotIn('ticket', co_ctx['allowed_actions'])

        # Compliance Officer without HOD cannot create Vendor or Ticket via AI action endpoint
        self.client.force_login(self.compliance_officer)
        r_vendor = self.client.post(
            reverse('ai_assistant:execute_action'),
            {'entity_type': 'vendor', 'name': 'Forbidden Vendor'},
        )
        self.assertEqual(r_vendor.status_code, 403)
        r_ticket = self.client.post(
            reverse('ai_assistant:execute_action'),
            {'entity_type': 'ticket', 'title': 'Forbidden Ticket'},
        )
        self.assertEqual(r_ticket.status_code, 403)

        # Asset creation IS allowed for Compliance Officer in Org A
        r_asset = self.client.post(
            reverse('ai_assistant:execute_action'),
            {'entity_type': 'asset', 'name': 'Officer Allowed Asset'},
        )
        self.assertEqual(r_asset.status_code, 200)
        self.assertEqual(Asset.objects.get(pk=r_asset.json()['id']).organization_id, self.org_a.pk)

        # Unassigned user with no org & no dept gets empty context and 403 on action
        unassigned = User.objects.create_user('ai_unassigned', password=self.password, role=User.ROLE_COMPLIANCE_OFFICER)
        u_ctx = build_tenant_grc_context(unassigned)
        self.assertEqual(u_ctx['organization_name'], 'No Assigned Organization')
        self.assertEqual(u_ctx['assets_count'], 0)
        self.assertEqual(u_ctx['allowed_actions'], [])
