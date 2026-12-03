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

        # Lead Auditor CANNOT onboard orgs, invite members, or access Platform Panel / Audit Logs / /org-admin/db/
        self.assertEqual(self.client.get(reverse('core:org_create')).status_code, 403)
        self.assertEqual(self.client.get(reverse('core:org_members', args=[self.org_a.pk])).status_code, 403)
        self.assertEqual(self.client.post(reverse('frameworks:delete', args=[self.fw.pk])).status_code, 403)
        self.assertEqual(self.client.get(reverse('core:platform_dashboard')).status_code, 403)
        self.assertEqual(self.client.get(reverse('core:history')).status_code, 403)
        self.assertEqual(self.client.get('/admin-ui/users/').status_code, 403)
        self.assertEqual(self.client.get('/org-admin/db/').status_code, 403)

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

        # Superadmin Platform Panel ONLY manages Organizations & Organization Admins (blocked from all tenant data)
        self.client.force_login(self.superadmin)
        plat = self.client.get(reverse('core:platform_dashboard'))
        self.assertEqual(plat.status_code, 200)
        self.assertContains(plat, 'Alpha FinTech')
        self.assertNotContains(plat, 'mt_lead')

        # Superadmin CANNOT create Lead Auditors, enter client workspaces, or open tenant GRC modules
        self.assertEqual(
            self.client.post('/platform/auditors/new/', {
                'username': 'blocked_lead', 'password': self.pw,
            }).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(reverse('core:platform_auditor_action', args=[self.lead_auditor.pk]), {'action': 'suspend'}).status_code,
            403,
        )
        self.assertEqual(self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk}).status_code, 403)
        for blocked_url in (
            reverse('core:portfolio'),
            reverse('assets:list'),
            reverse('risks:list'),
            reverse('core:history'),
            '/admin-ui/users/',
            '/org-admin/db/',
            '/ai/',
        ):
            self.assertEqual(self.client.get(blocked_url).status_code, 403, blocked_url)

        # Superadmin CAN access /admin (redirect), /admin-ui/service-runs/, and /settings/sign-out-all/
        self.assertEqual(self.client.get('/admin', follow=False).status_code, 301)
        self.assertEqual(self.client.get(reverse('core:service_runs')).status_code, 200)

        # Platform AdminSite (/admin/) exposes ONLY Organization, OrganizationMember, User, ServiceRun
        from core.admin import platform_admin_site
        self.assertEqual(
            {m._meta.label_lower for m in platform_admin_site._registry.keys()},
            {'core.organization', 'core.organizationmember', 'core.user', 'core.servicerun'},
        )
        self.assertEqual(self.client.get('/admin/').status_code, 200)
        self.assertEqual(self.client.get('/admin/core/organization/').status_code, 200)
        self.assertEqual(self.client.get('/admin/core/user/').status_code, 200)

    def test_notifications_pending_counters_and_digest_strict_tenant_isolation(self):
        from core.announcements import AUDIENCE_ALL, AUDIENCE_USERS, send_announcement
        from core.email_config import _recipients
        from core.management.commands.send_email_digest import _digest_items
        from core.notification_forms import NotificationComposeForm
        from core.notifications import Notification, create_notification
        from core.tenancy import reset_current_organization, set_current_organization

        n_a = create_notification(
            'asset_needs_owner', 'Alpha Asset Unowned', '/assets/',
            owner_dept=self.dept_a, organization=self.org_a,
        )
        n_b = create_notification(
            'asset_needs_owner', 'Beta Asset Unowned', '/assets/',
            owner_dept=self.dept_b, organization=self.org_b,
        )
        dm_b = Notification.objects.create(
            kind='announcement', title='Beta Private Ping',
            organization=self.org_b, recipient=self.officer_b,
        )

        # Compliance Officer A only sees Org A notifications; cannot read/dismiss Org B
        self.client.force_login(self.officer_a)
        resp_a = self.client.get(reverse('core:notifications'))
        self.assertEqual(resp_a.status_code, 200)
        self.assertContains(resp_a, 'Alpha Asset Unowned')
        self.assertNotContains(resp_a, 'Beta Asset Unowned')
        self.assertNotContains(resp_a, 'Beta Private Ping')
        self.assertEqual(resp_a.context['pending_assets']['count'], 1)

        self.client.post(reverse('core:notification_dismiss', args=[n_b.pk]))
        n_b.refresh_from_db()
        self.assertFalse(n_b.is_cleared)

        # Lead Auditor inside Org A only sees Org A notifications & Org A pending counts
        self.client.force_login(self.lead_auditor)
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk})
        sup_notifs = self.client.get(reverse('core:notifications'))
        self.assertContains(sup_notifs, 'Alpha Asset Unowned')
        self.assertNotContains(sup_notifs, 'Beta Asset Unowned')
        self.assertEqual(sup_notifs.context['pending_assets']['count'], 1)
        org_ids = {n.organization_id for n in sup_notifs.context['notifications']}
        self.assertEqual(org_ids, {self.org_a.pk})
        self.assertEqual(
            sup_notifs.context['unread_notification_count'],
            sup_notifs.context['unread_count'],
        )

        # Lead Auditor composing announcement inside Org A targets ONLY Org A depts & users
        self.client.force_login(self.lead_auditor)
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk})
        form = NotificationComposeForm(user=self.lead_auditor, organization=self.org_a)
        dept_pks = set(form.fields['departments'].queryset.values_list('pk', flat=True))
        user_pks = set(form.fields['users'].queryset.values_list('pk', flat=True))
        self.assertIn(self.dept_a.pk, dept_pks)
        self.assertNotIn(self.dept_b.pk, dept_pks)
        self.assertIn(self.officer_a.pk, user_pks)
        self.assertNotIn(self.officer_b.pk, user_pks)

        sent_org_a = send_announcement(
            self.lead_auditor, 'Alpha Maintenance', audience=AUDIENCE_ALL, organization=self.org_a,
        )
        self.assertEqual(len(sent_org_a), 1)
        self.assertEqual(sent_org_a[0].organization_id, self.org_a.pk)

        # Direct-user announcement rejects cross-org recipient silently
        cross = send_announcement(
            self.lead_auditor, 'Leak Attempt', audience=AUDIENCE_USERS,
            users=[self.officer_b], organization=self.org_a,
        )
        self.assertEqual(cross, [])

        # Immediate email _recipients stays within Org A (never picks superuser or Org B)
        recips_a = _recipients(n_a)
        recip_ids = {u.pk for u in recips_a}
        self.assertIn(self.officer_a.pk, recip_ids)
        self.assertNotIn(self.officer_b.pk, recip_ids)
        self.assertNotIn(self.superadmin.pk, recip_ids)

        # Email digest items strictly exclude Org B alerts for Officer A & Assistant
        token = set_current_organization(None)
        try:
            items_off_a, _ = _digest_items(self.officer_a)
            titles_off_a = {i['title'] for i in items_off_a}
            self.assertIn('Alpha Asset Unowned', titles_off_a)
            self.assertNotIn('Beta Asset Unowned', titles_off_a)
            self.assertNotIn('Beta Private Ping', titles_off_a)

            items_asst, _ = _digest_items(self.assistant)
            titles_asst = {i['title'] for i in items_asst}
            self.assertNotIn('Beta Asset Unowned', titles_asst)
        finally:
            reset_current_organization(token)

    def test_tickets_and_form_pickers_isolated_across_organizations(self):
        from audits.forms import ControlTestForm
        from incidents.forms import IncidentForm
        from tickets.forms import TicketForm
        from vulnerabilities.forms import FindingUpdateForm, ManualVulnerabilityForm

        Ticket.objects.create(
            title='Beta Urgent Task', owner_dept=self.dept_b, organization=self.org_b,
            assigned_to=self.officer_b, status='open',
        )

        # TicketForm and counters scoped cleanly for Lead Auditor inside Org A
        self.client.force_login(self.lead_auditor)
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk})
        t_resp = self.client.get(reverse('tickets:create'))
        self.assertEqual(t_resp.status_code, 200)
        self.assertEqual(t_resp.context['open_tickets_count'], 1)
        t_form = t_resp.context['form']
        self.assertEqual(list(t_form.fields['owner_dept'].queryset.values_list('pk', flat=True)), [self.dept_a.pk])
        assignee_ids = set(t_form.fields['assigned_to'].queryset.values_list('pk', flat=True))
        self.assertIn(self.officer_a.pk, assignee_ids)
        self.assertNotIn(self.officer_b.pk, assignee_ids)
        link_asset_ids = set(t_form.fields['link_asset'].queryset.values_list('pk', flat=True))
        self.assertIn(self.asset_a.pk, link_asset_ids)
        self.assertNotIn(self.asset_b.pk, link_asset_ids)

        # Lead Auditor creating a ticket inside Org B pins owner_dept to Org B (not None!)
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_b.pk})
        post_resp = self.client.post(reverse('tickets:create'), {
            'title': 'Beta Control Gap Ticket',
            'description': 'Follow up on Beta controls.',
            'priority': '2',
            'status': 'open',
            'owner_dept': str(self.dept_b.pk),
        })
        self.assertEqual(post_resp.status_code, 302)
        created_t = Ticket.objects.get(title='Beta Control Gap Ticket')
        self.assertEqual(created_t.organization_id, self.org_b.pk)
        self.assertEqual(created_t.owner_dept_id, self.dept_b.pk)

        # Cross-org ticket_assign attempt inside Org B is rejected
        self.client.post(reverse('tickets:assign', args=[created_t.pk]), {
            'assigned_to': str(self.officer_a.pk),
        })
        created_t.refresh_from_db()
        self.assertIsNone(created_t.assigned_to_id)

        # Other app forms inside Org A never leak Org B users/depts/assets
        v_form = ManualVulnerabilityForm(user=self.lead_auditor, organization=self.org_a)
        self.assertNotIn(self.asset_b.pk, v_form.fields['asset'].queryset.values_list('pk', flat=True))
        self.assertNotIn(self.officer_b.pk, v_form.fields['assigned_to'].queryset.values_list('pk', flat=True))
        self.assertNotIn(self.dept_b.pk, v_form.fields['assigned_team'].queryset.values_list('pk', flat=True))

        fu_form = FindingUpdateForm(user=self.lead_auditor, organization=self.org_a)
        self.assertNotIn(self.officer_b.pk, fu_form.fields['assigned_to'].queryset.values_list('pk', flat=True))

        inc_form = IncidentForm(user=self.lead_auditor, organization=self.org_a)
        self.assertIn('owner_dept', inc_form.fields)
        self.assertEqual(list(inc_form.fields['owner_dept'].queryset.values_list('pk', flat=True)), [self.dept_a.pk])

        ct_form = ControlTestForm(user=self.lead_auditor, organization=self.org_a)
        self.assertNotIn(self.officer_b.pk, ct_form.fields['tester'].queryset.values_list('pk', flat=True))

        # Smoke test TicketForm standalone with user=officer_a
        standalone_tf = TicketForm(user=self.officer_a)
        self.assertNotIn(self.officer_b.pk, standalone_tf.fields['assigned_to'].queryset.values_list('pk', flat=True))

    def test_admin_users_roles_and_org_removal_tenant_isolation(self):
        # Org A Admin sees ONLY Org A users & org-scoped role counts
        org_admin_a = User.objects.create_user(
            'mt_org_admin_a', 'moaa@example.com', self.pw,
            role=User.ROLE_ORG_ADMIN, department=self.dept_a, is_hod=True,
        )
        OrganizationMember.objects.create(
            user=org_admin_a, organization=self.org_a, role_in_org=User.ROLE_ORG_ADMIN,
        )
        self.client.force_login(org_admin_a)
        users_resp = self.client.get(reverse('core:users_list'))
        self.assertEqual(users_resp.status_code, 200)
        self.assertContains(users_resp, 'mt_officer_a')
        self.assertNotContains(users_resp, 'mt_officer_b')

        roles_resp = self.client.get(reverse('core:roles_permissions'))
        self.assertEqual(roles_resp.status_code, 200)
        self.assertContains(roles_resp, 'Alpha FinTech')
        officer_row = next(r for r in roles_resp.context['rbac_roles'] if r['code'] == User.ROLE_COMPLIANCE_OFFICER)
        self.assertEqual(officer_row['user_count'], 1)

        # Creating a Compliance Officer inside Org A auto-syncs OrganizationMember
        create_resp = self.client.post(reverse('core:user_create'), {
            'username': 'mt_officer_a2',
            'email': 'mtoa2@example.com',
            'first_name': 'Alpha',
            'last_name': 'Two',
            'role': User.ROLE_COMPLIANCE_OFFICER,
            'account_status': 'active',
            'department': str(self.dept_a.pk),
            'password1': 'Str0ngPass!4321',
            'password2': 'Str0ngPass!4321',
        })
        self.assertEqual(create_resp.status_code, 302)
        officer_a2 = User.objects.get(username='mt_officer_a2')
        self.assertTrue(OrganizationMember.objects.filter(user=officer_a2, organization=self.org_a).exists())

        # Removing Compliance Officer clears their org department too (no fallback leak!)
        mem_a2 = OrganizationMember.objects.get(user=officer_a2, organization=self.org_a)
        self.client.post(reverse('core:org_members', args=[self.org_a.pk]), {
            'action': 'remove',
            'member_id': str(mem_a2.pk),
        })
        officer_a2.refresh_from_db()
        self.assertIsNone(officer_a2.department_id)
        from core.tenancy import get_accessible_organizations
        self.assertEqual(get_accessible_organizations(officer_a2).count(), 0)

    def test_org_admin_tenant_django_base_and_isolated_vendors_categories(self):
        from io import BytesIO
        from openpyxl import load_workbook

        from assets.models import AssetCategory
        from core.excel_io import ASSETS, export_workbook, import_rows
        from policies.models import PolicyCategory
        from vendors.models import Vendor

        # Superadmin provisions dedicated Organization Admins for Org A and Org B
        self.client.force_login(self.superadmin)
        for uname, org in (('org_a_admin', self.org_a), ('org_b_admin', self.org_b)):
            resp = self.client.post(reverse('core:platform_create_org_admin'), {
                'organization': str(org.pk),
                'username': uname,
                'email': f'{uname}@example.com',
                'first_name': uname,
                'last_name': 'Admin',
                'password': 'OrgAdminPass!2026#',
            })
            self.assertRedirects(resp, reverse('core:platform_dashboard'), fetch_redirect_response=False)

        admin_a = User.objects.get(username='org_a_admin')
        admin_b = User.objects.get(username='org_b_admin')
        self.assertTrue(admin_a.is_org_admin)
        self.assertFalse(admin_a.is_staff)
        self.assertFalse(admin_a.is_superuser)
        self.assertTrue(admin_a.is_hod)
        self.assertTrue(admin_a.must_change_password)
        User.objects.filter(pk__in=[admin_a.pk, admin_b.pk]).update(must_change_password=False)
        admin_a.refresh_from_db()
        admin_b.refresh_from_db()

        # Single-org lock enforced for ORG_ADMIN
        dup = OrganizationMember(user=admin_a, organization=self.org_b, role_in_org=User.ROLE_ORG_ADMIN)
        with self.assertRaises(ValidationError):
            dup.full_clean()

        # Org A has AWS & Oracle + custom categories; Org B has MS Office & Meta + custom categories
        v_aws = Vendor.objects.create(name='AWS', owner_dept=self.dept_a, organization=self.org_a)
        Vendor.objects.create(name='Oracle', owner_dept=self.dept_a, organization=self.org_a)
        v_ms = Vendor.objects.create(name='MS Office', owner_dept=self.dept_b, organization=self.org_b)
        Vendor.objects.create(name='Meta', owner_dept=self.dept_b, organization=self.org_b)

        cat_a = AssetCategory.objects.create(name='Alpha Cloud Infra', organization=self.org_a)
        cat_b = AssetCategory.objects.create(name='Beta SaaS Suite', organization=self.org_b)
        RiskCategory.objects.create(name='Alpha FinTech Risk', organization=self.org_a)
        RiskCategory.objects.create(name='Beta Clinical Risk', organization=self.org_b)
        PolicyCategory.objects.create(name='Alpha Banking Policy', organization=self.org_a)
        PolicyCategory.objects.create(name='Beta HIPAA Policy', organization=self.org_b)

        # Org A Admin sees ONLY Org A vendors & categories in UI, forms, Excel, and /org-admin/db/
        self.client.force_login(admin_a)
        self.assertEqual(self.client.get('/platform/').status_code, 403)
        self.assertEqual(self.client.post(reverse('core:org_switch'), {'organization_id': self.org_b.pk}).status_code, 403)
        self.assertEqual(self.client.get('/admin/', follow=False).status_code, 302)  # rejected from global Superadmin admin

        v_list_a = self.client.get(reverse('vendors:list'))
        self.assertContains(v_list_a, 'AWS')
        self.assertContains(v_list_a, 'Oracle')
        self.assertNotContains(v_list_a, 'MS Office')
        self.assertNotContains(v_list_a, 'Meta')

        asset_create_a = self.client.get(reverse('assets:create'))
        self.assertEqual(asset_create_a.status_code, 200)
        form_a = asset_create_a.context['form']
        self.assertIn(cat_a.pk, form_a.fields['category'].queryset.values_list('pk', flat=True))
        self.assertNotIn(cat_b.pk, form_a.fields['category'].queryset.values_list('pk', flat=True))
        self.assertIn(v_aws.pk, form_a.fields['vendor'].queryset.values_list('pk', flat=True))
        self.assertNotIn(v_ms.pk, form_a.fields['vendor'].queryset.values_list('pk', flat=True))

        # Org A Admin manages Org A Django Base (/org-admin/db/) cleanly
        db_idx = self.client.get('/org-admin/db/')
        self.assertEqual(db_idx.status_code, 200)
        self.assertContains(db_idx, 'Alpha FinTech')

        db_vendors_a = self.client.get('/org-admin/db/vendors/vendor/')
        self.assertEqual(db_vendors_a.status_code, 200)
        self.assertContains(db_vendors_a, 'AWS')
        self.assertNotContains(db_vendors_a, 'MS Office')

        db_users_a = self.client.get('/org-admin/db/core/user/')
        self.assertContains(db_users_a, 'mt_officer_a')
        self.assertNotContains(db_users_a, 'mt_officer_b')
        self.assertNotContains(db_users_a, 'mt_super')

        # Cross-org direct Django Admin edit on Org B's vendor or user is blocked
        self.assertIn(self.client.get(f'/org-admin/db/vendors/vendor/{v_ms.pk}/change/').status_code, (302, 403, 404))
        self.assertIn(self.client.get(f'/org-admin/db/core/user/{self.officer_b.pk}/change/').status_code, (302, 403, 404))

        # Org A Admin can create a custom AssetCategory & Compliance Officer via UI/admin inside Org A
        db_cat_add = self.client.post('/org-admin/db/assets/assetcategory/add/', {
            'name': 'Alpha Payment Nodes',
            'description': 'Org A only category',
        })
        self.assertEqual(db_cat_add.status_code, 302)
        new_cat_a = AssetCategory.objects.get(name='Alpha Payment Nodes')
        self.assertEqual(new_cat_a.organization_id, self.org_a.pk)

        # Cannot privilege-escalate user role to SUPERADMIN via /admin-ui/users/new/,
        # while ORG_ADMIN can manage all tenant & audit roles inside their org.
        u_form_resp = self.client.get(reverse('core:user_create'))
        self.assertEqual(u_form_resp.status_code, 200)
        allowed_roles = {k for k, _ in u_form_resp.context['form'].fields['role'].choices}
        self.assertEqual(allowed_roles, {
            User.ROLE_COMPLIANCE_OFFICER,
            User.ROLE_ORG_ADMIN,
            User.ROLE_LEAD_AUDITOR,
            User.ROLE_AUDIT_ASSISTANT,
        })
        self.assertNotIn(User.ROLE_SUPERADMIN, allowed_roles)

        # Superadmin CANNOT open /org-admin/db/ either (returns 403)
        self.client.force_login(self.superadmin)
        self.assertEqual(self.client.get('/org-admin/db/').status_code, 403)

        # Org B Admin sees ONLY Org B vendors (MS Office, Meta) & categories, and Excel import rejects Org A's AWS
        self.client.force_login(admin_b)
        db_vendors_b = self.client.get('/org-admin/db/vendors/vendor/')
        self.assertContains(db_vendors_b, 'MS Office')
        self.assertContains(db_vendors_b, 'Meta')
        self.assertNotContains(db_vendors_b, 'AWS')
        self.assertNotContains(db_vendors_b, 'Alpha Payment Nodes')

        from core.tenancy import reset_current_organization, set_current_organization
        tok = set_current_organization(self.org_b)
        try:
            wb_resp = export_workbook(ASSETS, Asset.objects.none(), include_rows=False, user=admin_b)
            wb = load_workbook(BytesIO(wb_resp.content))
            lists_ws = wb['_Options']
            all_list_vals = {
                str(cell.value)
                for row in lists_ws.iter_rows()
                for cell in row
                if cell.value is not None
            }
            self.assertIn('MS Office', all_list_vals)
            self.assertIn('Beta SaaS Suite', all_list_vals)
            self.assertNotIn('AWS', all_list_vals)
            self.assertNotIn('Alpha Cloud Infra', all_list_vals)

            # Attempting to import an Asset in Org B pointing to Org A's vendor "AWS" must fail cleanly
            data_ws = wb['Data']
            headers = [c.value for c in data_ws[1]]
            row_vals = [''] * len(headers)
            row_vals[headers.index('Name')] = 'Beta Test Server'
            row_vals[headers.index('Description')] = 'Description long enough for validation check.'
            row_vals[headers.index('Vendor')] = 'AWS'
            data_ws.append(row_vals)
            buf = BytesIO()
            wb.save(buf)
            buf.seek(0)
            res = import_rows(ASSETS, load_workbook(buf, read_only=True, data_only=True), admin_b)
            self.assertEqual(res['created'], 0)
            self.assertEqual(len(res['errors']), 1)
        finally:
            reset_current_organization(tok)

        # Compliance Officer & Lead Auditor cannot open /org-admin/db/ (returns 403)
        self.client.force_login(self.officer_a)
        self.assertEqual(self.client.get('/org-admin/db/').status_code, 403)
        self.client.force_login(self.lead_auditor)
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk})
        self.assertEqual(self.client.get('/org-admin/db/').status_code, 403)

        # Global /admin/ (Django Base for Superadmin) exposes ONLY Organization,
        # OrganizationMember, User, and read-only ServiceRun.
        from core.admin import platform_admin_site
        from core.tenant_admin import tenant_admin_site

        self.assertEqual(
            {m._meta.label_lower for m in platform_admin_site._registry.keys()},
            {'core.organization', 'core.organizationmember', 'core.user', 'core.servicerun'},
        )
        self.assertEqual(
            {m._meta.label_lower for m in tenant_admin_site._registry.keys()},
            {
                'core.user', 'core.department', 'core.organisationprofile',
                'vendors.vendor', 'assets.assetcategory',
                'risks.riskcategory', 'policies.policycategory',
            },
        )
        self.client.force_login(self.superadmin)
        self.assertEqual(self.client.get('/admin/').status_code, 200)
        self.assertEqual(self.client.get('/admin/vendors/vendor/').status_code, 404)
        self.assertEqual(self.client.get('/org-admin/db/').status_code, 403)

        # Superadmin sign-out-all works (not 403)
        self.assertEqual(self.client.post(reverse('core:sign_out_all_devices')).status_code, 302)
        self.superadmin.refresh_from_db()
        self.client.force_login(self.superadmin)

        # Org Admin cannot access operational workflow tables in /org-admin/db/ (returns 404)
        # or mutate global Framework / FrameworkControl catalog (returns 403)
        self.client.force_login(admin_a)
        self.assertEqual(self.client.get('/org-admin/db/audits/evidenceitem/').status_code, 404)
        self.assertEqual(self.client.get('/org-admin/db/risks/risk/').status_code, 404)
        self.assertEqual(self.client.get(reverse('frameworks:create')).status_code, 403)
        self.assertEqual(self.client.get(reverse('frameworks:update', args=[self.fw.pk])).status_code, 403)
        self.assertEqual(self.client.post(reverse('frameworks:delete', args=[self.fw.pk])).status_code, 403)
        self.assertEqual(self.client.get(reverse('frameworks:control_create')).status_code, 403)

        # ComplianceAssessment.framework uses on_delete=PROTECT
        from datetime import date
        from django.db.models import ProtectedError
        from frameworks.models import ComplianceAssessment

        ComplianceAssessment.objects.create(
            framework=self.fw,
            name='Alpha Protected Assessment',
            owner_dept=self.dept_a,
            organization=self.org_a,
            assessment_date=date.today(),
        )
        with self.assertRaises(ProtectedError):
            self.fw.delete()

        # Cross-tenant auditor enumeration & shared-user hijack protections
        ext_auditor = User.objects.create_user(
            'secret_ext_lead', 'secret_ext@otherfirm.example', self.pw,
            role=User.ROLE_LEAD_AUDITOR, is_hod=True,
        )
        OrganizationMember.objects.create(
            user=ext_auditor, organization=self.org_b, role_in_org=User.ROLE_LEAD_AUDITOR,
        )
        members_page = self.client.get(reverse('core:org_members', args=[self.org_a.pk]))
        self.assertEqual(members_page.status_code, 200)
        self.assertNotContains(members_page, 'secret_ext_lead')

        # Exact-match required to invite an existing external auditor
        bad_inv = self.client.post(reverse('core:org_members', args=[self.org_a.pk]), {
            'action': 'invite_existing',
            'username': 'secret_ext_lead',
            'email': 'wrong@otherfirm.example',
        })
        self.assertEqual(bad_inv.status_code, 302)
        self.assertFalse(OrganizationMember.objects.filter(user=ext_auditor, organization=self.org_a).exists())

        good_inv = self.client.post(reverse('core:org_members', args=[self.org_a.pk]), {
            'action': 'invite_existing',
            'username': 'secret_ext_lead',
            'email': 'secret_ext@otherfirm.example',
        })
        self.assertEqual(good_inv.status_code, 302)
        self.assertTrue(OrganizationMember.objects.filter(user=ext_auditor, organization=self.org_a).exists())

        # Shared multi-org auditor cannot be hijacked/edited/reset by Org A's admin
        self.assertEqual(self.client.get(reverse('core:user_update', args=[ext_auditor.pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse('core:user_revoke_sessions', args=[ext_auditor.pk])).status_code, 404)
        self.assertEqual(
            self.client.post(f'/org-admin/db/core/user/{ext_auditor.pk}/change/', {
                'username': ext_auditor.username,
                'role': User.ROLE_COMPLIANCE_OFFICER,
            }).status_code,
            403,
        )

        from core.forms import CustomUserChangeForm
        ext_auditor.department = self.dept_b
        ext_auditor.save(update_fields=['department'])
        form_cross = CustomUserChangeForm(instance=ext_auditor, user=admin_a, organization=self.org_a)
        self.assertNotIn(self.dept_b.pk, form_cross.fields['department'].queryset.values_list('pk', flat=True))
        self.assertTrue(form_cross.fields['role'].disabled)

        self.client.force_login(self.superadmin)

        # Superadmin can add an Organization and an Org Admin directly via /admin/
        add_org_resp = self.client.post('/admin/core/organization/add/', {
            'name': 'Gamma Global Corp',
            'industry': 'Energy',
            'status': 'active',
            'contact_email': 'ops@gamma.example',
            'notes': '',
            'memberships-TOTAL_FORMS': '0',
            'memberships-INITIAL_FORMS': '0',
            'memberships-MIN_NUM_FORMS': '0',
            'memberships-MAX_NUM_FORMS': '1000',
        })
        self.assertEqual(add_org_resp.status_code, 302)
        gamma = Organization.objects.get(name='Gamma Global Corp')

        add_user_resp = self.client.post('/admin/core/user/add/', {
            'organization': gamma.pk,
            'username': 'gamma_org_admin',
            'email': 'oa@gamma.example',
            'first_name': 'Gamma',
            'last_name': 'Admin',
            'password1': 'GammaStrongPass!2026',
            'password2': 'GammaStrongPass!2026',
        })
        self.assertEqual(add_user_resp.status_code, 302)
        gamma_admin = User.objects.get(username='gamma_org_admin')
        self.assertEqual(gamma_admin.role, User.ROLE_ORG_ADMIN)
        self.assertFalse(gamma_admin.is_superuser)
        self.assertFalse(gamma_admin.is_staff)
        self.assertTrue(gamma_admin.is_org_admin)
        self.assertEqual(gamma_admin.department.organization_id, gamma.pk)
        self.assertTrue(
            OrganizationMember.objects.filter(
                user=gamma_admin, organization=gamma, role_in_org=User.ROLE_ORG_ADMIN,
            ).exists()
        )
