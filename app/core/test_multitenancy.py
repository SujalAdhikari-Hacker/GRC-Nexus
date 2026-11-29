"""Comprehensive multi-tenant isolation, 4-tier RBAC, workflow, and logo tests."""
from pathlib import Path

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from assets.models import Asset
from audits.models import ActionItem, Audit, AuditFinding, EvidenceItem, ReviewComment
from controls.models import Control
from core.audit_log import AuditLog
from core.models import Organization, OrganizationMember, User
from frameworks.models import Framework
from policies.models import Policy
from risks.models import Risk, RiskCategory
from tickets.models import Ticket


class MultiTenantPlatformTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.pw = 'StrongPass!9876'
        cls.superadmin = User.objects.create_superuser(
            'mt_super', 'mts@example.com', cls.pw,
        )
        cls.lead_auditor = User.objects.create_user(
            'mt_lead', 'mtl@example.com', cls.pw,
            role=User.ROLE_LEAD_AUDITOR, is_hod=True, account_status='active',
        )
        cls.assistant = User.objects.create_user(
            'mt_asst', 'mta@example.com', cls.pw,
            role=User.ROLE_AUDIT_ASSISTANT, account_status='active',
        )

        cls.org_a = Organization.objects.create(
            name='Alpha FinTech', industry='FinTech', created_by_auditor=cls.lead_auditor,
        )
        cls.org_b = Organization.objects.create(
            name='Beta Healthcare', industry='Healthcare', created_by_auditor=cls.lead_auditor,
        )
        cls.dept_a = cls.org_a.get_default_department()
        cls.dept_b = cls.org_b.get_default_department()

        cls.officer_a = User.objects.create_user(
            'mt_officer_a', 'mtoa@example.com', cls.pw,
            role=User.ROLE_COMPLIANCE_OFFICER, department=cls.dept_a,
        )
        cls.officer_b = User.objects.create_user(
            'mt_officer_b', 'mtob@example.com', cls.pw,
            role=User.ROLE_COMPLIANCE_OFFICER, department=cls.dept_b,
        )

        OrganizationMember.objects.create(
            user=cls.lead_auditor, organization=cls.org_a, role_in_org=User.ROLE_LEAD_AUDITOR,
        )
        OrganizationMember.objects.create(
            user=cls.lead_auditor, organization=cls.org_b, role_in_org=User.ROLE_LEAD_AUDITOR,
        )
        # Assistant is assigned ONLY to Org A
        OrganizationMember.objects.create(
            user=cls.assistant, organization=cls.org_a, role_in_org=User.ROLE_AUDIT_ASSISTANT,
        )
        OrganizationMember.objects.create(
            user=cls.officer_a, organization=cls.org_a, role_in_org=User.ROLE_COMPLIANCE_OFFICER,
        )
        OrganizationMember.objects.create(
            user=cls.officer_b, organization=cls.org_b, role_in_org=User.ROLE_COMPLIANCE_OFFICER,
        )

        cls.fw = Framework.objects.create(name='MT ISO 27001', version='2022')
        cls.org_a.assigned_frameworks.add(cls.fw)

        cls.cat = RiskCategory.objects.create(name='MT Category')

        cls.asset_a = Asset.objects.create(
            name='Alpha Core Server', criticality=4,
            owner_dept=cls.dept_a, organization=cls.org_a,
            description='Primary production server owned by Alpha FinTech.',
        )
        cls.asset_b = Asset.objects.create(
            name='Beta EHR Cluster', criticality=4,
            owner_dept=cls.dept_b, organization=cls.org_b,
            description='Electronic health records cluster owned by Beta Healthcare.',
        )
        cls.risk_a = Risk.objects.create(
            title='Alpha Key Leakage', category=cls.cat, likelihood=4, impact=5,
            owner_dept=cls.dept_a, organization=cls.org_a,
        )
        cls.risk_b = Risk.objects.create(
            title='Beta PHI Breach', category=cls.cat, likelihood=4, impact=5,
            owner_dept=cls.dept_b, organization=cls.org_b,
        )
        cls.audit_a = Audit.objects.create(
            name='Alpha Q4 Audit', owner_dept=cls.dept_a, organization=cls.org_a,
            auditor_lead=cls.lead_auditor, status='in_progress',
        )
        cls.audit_b = Audit.objects.create(
            name='Beta Q4 Audit', owner_dept=cls.dept_b, organization=cls.org_b,
            auditor_lead=cls.lead_auditor, status='in_progress',
        )
        cls.evidence_a = EvidenceItem.objects.create(
            title='Alpha SOC Evidence', audit=cls.audit_a,
            owner_dept=cls.dept_a, organization=cls.org_a, owner_user=cls.officer_a,
        )
        cls.evidence_b = EvidenceItem.objects.create(
            title='Beta HIPAA Evidence', audit=cls.audit_b,
            owner_dept=cls.dept_b, organization=cls.org_b, owner_user=cls.officer_b,
        )
        cls.finding_a = AuditFinding.objects.create(
            title='Alpha Access Gap', audit=cls.audit_a,
            owner_dept=cls.dept_a, organization=cls.org_a, status='resolved',
        )
        cls.action_a = ActionItem.objects.create(
            finding=cls.finding_a, title='Enable MFA everywhere',
            owner_dept=cls.dept_a, organization=cls.org_a,
        )
        cls.policy_a = Policy.objects.create(
            code='POL-MT-1', title='Alpha Access Policy',
            owner_dept=cls.dept_a, organization=cls.org_a, status='review',
        )
        cls.policy_b = Policy.objects.create(
            code='POL-MT-1', title='Beta Privacy Policy',  # Same code across two tenants!
            owner_dept=cls.dept_b, organization=cls.org_b, status='approved',
        )
        cls.ticket_a = Ticket.objects.create(
            title='Alpha Task', owner_dept=cls.dept_a, organization=cls.org_a,
            assigned_to=cls.officer_a,
        )

    def test_logo_and_favicon_brand_assets_exist(self):
        img_dir = Path(settings.BASE_DIR) / 'static' / 'img'
        for filename in (
            'logo.png', 'logo.svg', 'favicon.svg', 'favicon.png',
            'favicon-32.png', 'favicon.ico', 'apple-touch-icon.png',
        ):
            self.assertTrue((img_dir / filename).exists(), f'Missing {filename}')

    def test_compliance_officer_single_org_lock_at_model_layer(self):
        dup = OrganizationMember(
            user=self.officer_a,
            organization=self.org_b,
            role_in_org=User.ROLE_COMPLIANCE_OFFICER,
        )
        with self.assertRaises(ValidationError):
            dup.full_clean()

    def test_login_redirects_per_role(self):
        # Superadmin -> /platform/
        r_sup = self.client.post(reverse('login'), {'username': 'mt_super', 'password': self.pw})
        self.assertRedirects(r_sup, reverse('core:platform_dashboard'), fetch_redirect_response=False)
        self.client.logout()

        # Lead Auditor -> /portfolio/
        r_lead = self.client.post(reverse('login'), {'username': 'mt_lead', 'password': self.pw})
        self.assertRedirects(r_lead, reverse('core:portfolio'), fetch_redirect_response=False)
        self.client.logout()

        # Audit Assistant -> /portfolio/
        r_asst = self.client.post(reverse('login'), {'username': 'mt_asst', 'password': self.pw})
        self.assertRedirects(r_asst, reverse('core:portfolio'), fetch_redirect_response=False)
        self.client.logout()

        # Compliance Officer -> bypasses portfolio and lands straight on /
        r_off = self.client.post(reverse('login'), {'username': 'mt_officer_a', 'password': self.pw})
        self.assertRedirects(r_off, reverse('core:dashboard'), fetch_redirect_response=False)

    def test_strict_tenant_isolation_for_compliance_officer(self):
        self.client.force_login(self.officer_a)

        # Own org records are visible
        resp = self.client.get(reverse('assets:list'))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Alpha Core Server')
        self.assertNotContains(resp, 'Beta EHR Cluster')

        # Cross-tenant direct detail access returns 404 (not leaked)
        self.assertEqual(self.client.get(reverse('assets:detail', args=[self.asset_b.pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse('risks:detail', args=[self.risk_b.pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse('audits:detail', args=[self.audit_b.pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse('policies:detail', args=[self.policy_b.pk])).status_code, 404)

        # Compliance officer cannot switch organizations or pass another org header/query
        self.assertEqual(
            self.client.post(reverse('core:org_switch'), {'organization_id': self.org_b.pk}).status_code,
            403,
        )
        self.assertEqual(
            self.client.get(reverse('assets:list'), HTTP_X_ORGANIZATION_ID=str(self.org_b.pk)).status_code,
            403,
        )
        # Company switcher UI is hidden for Compliance Officer
        dash = self.client.get(reverse('core:dashboard'))
        self.assertNotContains(dash, 'id="companySwitcherBtn"')
        self.assertContains(dash, 'Compliance Portal')

    def test_lead_auditor_context_switching_and_client_management(self):
        self.client.force_login(self.lead_auditor)

        # Portfolio renders both orgs
        port = self.client.get(reverse('core:portfolio'))
        self.assertEqual(port.status_code, 200)
        self.assertContains(port, 'Alpha FinTech')
        self.assertContains(port, 'Beta Healthcare')
        self.assertContains(port, 'Manage / Enter Workspace')

        # Switch to Org A -> sees only Org A records
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk})
        assets_a = self.client.get(reverse('assets:list'))
        self.assertContains(assets_a, 'Alpha Core Server')
        self.assertNotContains(assets_a, 'Beta EHR Cluster')

        # Switch to Org B -> sees only Org B records
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_b.pk})
        assets_b = self.client.get(reverse('assets:list'))
        self.assertContains(assets_b, 'Beta EHR Cluster')
        self.assertNotContains(assets_b, 'Alpha Core Server')

        # Lead Auditor can onboard a new org and assign frameworks
        new_org_resp = self.client.post(reverse('core:org_create'), {
            'name': 'Gamma Bank',
            'industry': 'Banking',
            'status': 'active',
            'assigned_frameworks': [self.fw.pk],
        })
        self.assertEqual(new_org_resp.status_code, 302)
        gamma = Organization.objects.get(name='Gamma Bank')
        self.assertEqual(gamma.created_by_auditor, self.lead_auditor)

        # Lead Auditor is blocked from Superadmin Platform Panel & Audit Logs
        self.assertEqual(self.client.get(reverse('core:platform_dashboard')).status_code, 403)
        self.assertEqual(self.client.get(reverse('core:history')).status_code, 403)

    def test_audit_assistant_scope_and_sign_off_restrictions(self):
        self.client.force_login(self.assistant)

        # Assigned to Org A only — switching to Org B must return 403
        self.assertEqual(
            self.client.post(reverse('core:org_switch'), {'organization_id': self.org_b.pk}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk}).status_code,
            302,
        )

        # Forbidden from onboarding orgs, inviting members, deleting frameworks/findings
        self.assertEqual(self.client.get(reverse('core:org_create')).status_code, 403)
        self.assertEqual(self.client.get(reverse('core:org_members', args=[self.org_a.pk])).status_code, 403)
        self.assertEqual(self.client.post(reverse('frameworks:delete', args=[self.fw.pk])).status_code, 403)
        self.assertEqual(self.client.post(reverse('audits:finding_delete', args=[self.finding_a.pk])).status_code, 403)

        # Forbidden from final sign-off / approval
        self.assertEqual(
            self.client.post(reverse('audits:audit_sign_off', args=[self.audit_a.pk]), {'decision': 'approved'}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(reverse('audits:evidence_approve', args=[self.evidence_a.pk]), {'decision': 'approved'}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(reverse('audits:finding_verify', args=[self.finding_a.pk]), {'decision': 'verified'}).status_code,
            403,
        )

        # UI hides Final Approve / Sign-Off and shows Submit for Lead Review
        audit_html = self.client.get(reverse('audits:detail', args=[self.audit_a.pk]))
        self.assertNotContains(audit_html, 'Final Approve &amp; Sign-Off')
        self.assertContains(audit_html, 'Submit for Lead Auditor Review')

        # Allowed: preliminary verification, review comment, submit audit & finding for Lead review
        self.assertEqual(
            self.client.post(reverse('audits:evidence_prelim_review', args=[self.evidence_a.pk]), {
                'decision': 'prelim_verified', 'review_notes': 'Checked SHA256 and dates.',
            }).status_code,
            302,
        )
        self.evidence_a.refresh_from_db()
        self.assertEqual(self.evidence_a.review_status, 'prelim_verified')

        self.assertEqual(
            self.client.post(reverse('audits:audit_submit_review', args=[self.audit_a.pk])).status_code,
            302,
        )
        self.audit_a.refresh_from_db()
        self.assertEqual(self.audit_a.status, 'pending_review')

    def test_compliance_officer_workflows_and_restrictions(self):
        self.client.force_login(self.officer_a)

        # Cannot create audits, score/verify/approve evidence, delete findings, or self-approve policy
        self.assertEqual(self.client.get(reverse('audits:create')).status_code, 403)
        self.assertEqual(self.client.get(reverse('audits:evidence_score_create', args=[self.evidence_a.pk])).status_code, 403)
        self.assertEqual(self.client.post(reverse('audits:evidence_prelim_review', args=[self.evidence_a.pk]), {'decision': 'prelim_verified'}).status_code, 403)
        self.assertEqual(self.client.post(reverse('audits:evidence_approve', args=[self.evidence_a.pk]), {'decision': 'approved'}).status_code, 403)
        self.assertEqual(self.client.post(reverse('audits:finding_delete', args=[self.finding_a.pk])).status_code, 403)
        self.assertEqual(self.client.post(reverse('policies:transition', args=[self.policy_a.pk]), {'action': 'approve'}).status_code, 403)

        # Allowed: mark evidence & action item & ticket Ready for Review, and post comment reply
        self.assertEqual(self.client.post(reverse('audits:evidence_mark_ready', args=[self.evidence_a.pk])).status_code, 302)
        self.evidence_a.refresh_from_db()
        self.assertEqual(self.evidence_a.review_status, 'ready_for_review')

        self.assertEqual(self.client.post(reverse('audits:action_ready', args=[self.action_a.pk])).status_code, 302)
        self.action_a.refresh_from_db()
        self.assertEqual(self.action_a.status, 'ready_for_review')

        self.assertEqual(self.client.post(reverse('tickets:update_status', args=[self.ticket_a.pk]), {'status': 'ready_for_review'}).status_code, 302)
        self.ticket_a.refresh_from_db()
        self.assertEqual(self.ticket_a.status, 'ready_for_review')

        self.assertEqual(self.client.post(reverse('audits:finding_comment', args=[self.finding_a.pk]), {'body': 'MFA rollout scheduled.'}).status_code, 302)
        self.assertTrue(ReviewComment.objects.filter(finding=self.finding_a, author=self.officer_a).exists())

    def test_lead_auditor_final_sign_off_and_superadmin_platform_panel(self):
        # Lead Auditor completes final sign-off on audit & finding
        self.client.force_login(self.lead_auditor)
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk})
        self.assertEqual(
            self.client.post(reverse('audits:audit_sign_off', args=[self.audit_a.pk]), {
                'decision': 'approved', 'sign_off_notes': 'All controls signed off.',
            }).status_code,
            302,
        )
        self.audit_a.refresh_from_db()
        self.assertEqual(self.audit_a.status, 'approved')
        self.assertEqual(self.audit_a.signed_off_by, self.lead_auditor)

        # Superadmin Platform Panel manages Lead Auditors and filters global Audit Logs by org
        self.client.force_login(self.superadmin)
        plat = self.client.get(reverse('core:platform_dashboard'))
        self.assertEqual(plat.status_code, 200)
        self.assertContains(plat, 'mt_lead')
        self.assertContains(plat, 'Alpha FinTech')

        self.assertEqual(
            self.client.post(reverse('core:platform_auditor_action', args=[self.lead_auditor.pk]), {'action': 'suspend'}).status_code,
            302,
        )
        self.lead_auditor.refresh_from_db()
        self.assertEqual(self.lead_auditor.account_status, 'suspended')
        self.assertFalse(self.lead_auditor.is_active)

        # Reactivate cleanly
        self.assertEqual(
            self.client.post(reverse('core:platform_auditor_action', args=[self.lead_auditor.pk]), {'action': 'reactivate'}).status_code,
            302,
        )
        self.lead_auditor.refresh_from_db()
        self.assertTrue(self.lead_auditor.is_active)

        # Audit Logs record organization filter
        hist = self.client.get(reverse('core:history'), {'org': self.org_a.pk})
        self.assertEqual(hist.status_code, 200)
        self.assertTrue(AuditLog.objects.filter(organization=self.org_a).exists())
