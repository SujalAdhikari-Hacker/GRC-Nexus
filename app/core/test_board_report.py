"""Tests for the scheduled monthly executive PDF board-report pack."""
from datetime import timedelta
from io import StringIO

from django.core import mail
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from core.executive_report import build_executive_report
from core.models import Department, OrganisationProfile, Organization, OrganizationMember, ServiceRun, User
from core.reports import render_pdf_bytes
from core.tenancy import set_current_organization


class BoardReportPackTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name='Board Report Org')
        cls.dept = Department.objects.create(name='Executive Office', organization=cls.org)
        cls.superuser = User.objects.create_superuser(
            username='board_admin',
            email='board-admin@example.com',
            password='StrongPassword!123',
        )
        cls.org_admin = User.objects.create_user(
            username='board_org_admin',
            email='board-oa@example.com',
            password='StrongPassword!123',
            role=User.ROLE_ORG_ADMIN,
            department=cls.dept,
            is_hod=True,
        )
        OrganizationMember.objects.create(
            user=cls.org_admin,
            organization=cls.org,
            role_in_org=User.ROLE_ORG_ADMIN,
        )
        cls.normal_user = User.objects.create_user(
            username='board_viewer',
            email='viewer@example.com',
            password='StrongPassword!123',
            department=cls.dept,
        )
        OrganizationMember.objects.create(
            user=cls.normal_user,
            organization=cls.org,
            role_in_org=User.ROLE_COMPLIANCE_OFFICER,
        )

    def test_render_pdf_bytes_returns_valid_pdf_without_request(self):
        set_current_organization(self.org)
        try:
            ctx = build_executive_report(self.org_admin)
        finally:
            set_current_organization(None)
        pdf = render_pdf_bytes(
            'reports/executive_report.html',
            ctx,
            generated_by=self.org_admin,
        )
        self.assertTrue(pdf.startswith(b'%PDF-'))
        self.assertGreater(len(pdf), 5000)

    def test_command_sends_pdf_records_servicerun_and_enforces_monthly_window(self):
        org = OrganisationProfile.get(organization=self.org)
        org.board_report_recipients = 'board@example.com, ciso@example.com'
        org.board_report_enabled = True
        org.save()

        # Verify multi-org sweep sends independent board reports to every active org
        org2 = Organization.objects.create(name='Board Report Org 2', status='active')
        dept2 = Department.objects.create(name='Org2 Office', organization=org2)
        oa2 = User.objects.create_user(
            username='board_org2_admin',
            email='board-oa2@example.com',
            password='StrongPassword!123',
            role=User.ROLE_ORG_ADMIN,
            department=dept2,
            is_hod=True,
        )
        OrganizationMember.objects.create(user=oa2, organization=org2, role_in_org=User.ROLE_ORG_ADMIN)
        prof2 = OrganisationProfile.get(organization=org2)
        prof2.board_report_recipients = 'board2@example.com'
        prof2.board_report_enabled = True
        prof2.save()

        out = StringIO()
        call_command('send_board_report', stdout=out)

        self.assertEqual(len(mail.outbox), 2)
        self.assertEqual(mail.outbox[0].to, ['board@example.com', 'ciso@example.com'])
        self.assertEqual(mail.outbox[1].to, ['board2@example.com'])
        msg = mail.outbox[0]
        self.assertEqual(len(msg.attachments), 1)
        att_name, att_bytes, att_mime = msg.attachments[0]
        self.assertTrue(att_name.startswith('grcnexus_board_report_'))
        self.assertTrue(att_name.endswith('.pdf'))
        self.assertEqual(att_mime, 'application/pdf')
        self.assertTrue(bytes(att_bytes).startswith(b'%PDF-'))

        org.refresh_from_db()
        self.assertIsNotNone(org.last_board_report_sent_at)
        self.assertEqual(org.last_board_report_date, timezone.localdate())

        run = ServiceRun.objects.get(service='send_board_report')
        self.assertEqual(run.status, 'ok')
        self.assertEqual(run.counts.get('sent'), 2)

        # Immediate second run without --force is skipped by monthly cooldown
        call_command('send_board_report', stdout=StringIO())
        self.assertEqual(len(mail.outbox), 2)

        # --force sends even within the cooldown window
        call_command('send_board_report', force=True, stdout=StringIO())
        self.assertEqual(len(mail.outbox), 4)

    def test_disabled_flag_and_dry_run_behave_cleanly(self):
        org = OrganisationProfile.get(organization=self.org)
        org.board_report_enabled = False
        org.board_report_recipients = 'board@example.com'
        org.save()

        call_command('send_board_report', stdout=StringIO())
        self.assertEqual(len(mail.outbox), 0)

        call_command('send_board_report', force=True, dry_run=True, stdout=StringIO())
        self.assertEqual(len(mail.outbox), 0)
        org.refresh_from_db()
        self.assertIsNone(org.last_board_report_sent_at)
        self.assertFalse(ServiceRun.objects.filter(service='send_board_report', counts__sent=1).exists())

    def test_settings_send_now_view_superuser_only(self):
        profile = OrganisationProfile.get(organization=self.org)
        profile.board_report_recipients = 'board@example.com'
        profile.board_report_enabled = True
        profile.save()

        url = reverse('core:send_board_report_now')
        self.client.force_login(self.normal_user)
        self.assertEqual(self.client.post(url).status_code, 403)

        self.client.force_login(self.superuser)
        self.assertEqual(self.client.post(url).status_code, 403)

        self.client.force_login(self.org_admin)
        resp_ok = self.client.post(url)
        self.assertRedirects(resp_ok, reverse('core:settings'))
        self.assertEqual(len(mail.outbox), 1)


class PdfReportsV330Tests(TestCase):
    """Verify v3.3.0 executive, operational, audit, and export PDF reports."""

    @classmethod
    def setUpTestData(cls):
        today = timezone.localdate()
        cls.org_a = Organization.objects.create(name='PDF Org A')
        cls.org_b = Organization.objects.create(name='PDF Org B')
        cls.dept_a = Department.objects.create(name='Security Operations', organization=cls.org_a)
        cls.dept_b = Department.objects.create(name='Finance Office', organization=cls.org_b)
        cls.superuser = User.objects.create_superuser(
            username='pdf_super',
            email='pdf-super@example.com',
            password='StrongPassword!123',
        )
        cls.org_admin = User.objects.create_user(
            username='pdf_org_admin',
            email='pdf-oa@example.com',
            password='StrongPassword!123',
            role=User.ROLE_ORG_ADMIN,
            department=cls.dept_a,
            is_hod=True,
        )
        OrganizationMember.objects.create(
            user=cls.org_admin,
            organization=cls.org_a,
            role_in_org=User.ROLE_ORG_ADMIN,
        )
        cls.user_b = User.objects.create_user(
            username='pdf_user_b',
            email='pdf-b@example.com',
            password='StrongPassword!123',
            department=cls.dept_b,
        )
        OrganizationMember.objects.create(
            user=cls.user_b,
            organization=cls.org_b,
            role_in_org=User.ROLE_COMPLIANCE_OFFICER,
        )

        from assets.models import Asset
        from audits.models import Audit, AuditFinding, EvidenceItem, EvidenceVersion
        from incidents.models import Incident
        from risks.models import Risk, RiskCategory
        from tickets.models import Ticket
        from vendors.models import Vendor
        from vulnerabilities.models import Finding, Vulnerability

        cls.asset = Asset.objects.create(
            asset_id='AST-9001',
            name='Core Payment Gateway',
            description='Primary production payment processing gateway host.',
            owner_dept=cls.dept_a,
            organization=cls.org_a,
            criticality=4,
            rto_hours=48,
            rpo_hours=4,
            mtpd_hours=24,  # RTO > MTPD -> BIA gap
        )
        cat = RiskCategory.objects.create(name='Infrastructure Risk', organization=cls.org_a)
        cls.risk = Risk.objects.create(
            title='Critical Edge Gateway Exposure',
            category=cat,
            owner_dept=cls.dept_a,
            organization=cls.org_a,
            likelihood=4,
            impact=5,
            inherent_score=20,
            residual_score=20,
        )
        vuln = Vulnerability.objects.create(
            cve_id='CVE-2026-9001',
            title='Critical Authentication Bypass',
            cvss_score='9.8',
            cvss_severity='critical',
            kev_status=True,
        )
        cls.finding = Finding.objects.create(
            vulnerability=vuln,
            asset=cls.asset,
            owner_dept=cls.dept_a,
            organization=cls.org_a,
            discovered_date=today - timedelta(days=10),
            status='new',
        )
        cls.vendor = Vendor.objects.create(
            vendor_id='VEN-9001',
            name='CloudHost Alpha',
            owner_dept=cls.dept_a,
            organization=cls.org_a,
            tier=1,
            certifications=['ISO27001'],
            contract_renewal_date=today - timedelta(days=5),
            contact_email='security@cloudhost.example',
        )
        cls.incident = Incident.objects.create(
            title='Significant NIS2 Edge Intrusion',
            description='Detected suspicious edge intrusion attempt.',
            owner_dept=cls.dept_a,
            organization=cls.org_a,
            severity='critical',
            status='detected',
            nis2_significant=True,
            detected_at=timezone.now() - timedelta(hours=30),
        )
        cls.audit = Audit.objects.create(
            name='Annual ISO 27001 Audit',
            owner_dept=cls.dept_a,
            organization=cls.org_a,
        )
        cls.audit_finding = AuditFinding.objects.create(
            title='Privilege Review Evidence Missing',
            severity='high',
            status='open',
            audit=cls.audit,
            owner_dept=cls.dept_a,
            organization=cls.org_a,
            due_date=today - timedelta(days=2),
        )
        cls.ticket = Ticket.objects.create(
            title='Patch Edge Gateway Authentication',
            priority=4,
            status='open',
            owner_dept=cls.dept_a,
            organization=cls.org_a,
            due_date=today - timedelta(days=2),
        )
        cls.evidence = EvidenceItem.objects.create(
            title='Firewall Rule Export',
            audit=cls.audit,
            owner_dept=cls.dept_a,
            organization=cls.org_a,
        )
        EvidenceVersion.objects.create(
            evidence=cls.evidence,
            version=1,
            file_path='audit_evidence/fw_rules.json',
            file_name='fw_rules.json',
            size_bytes=512,
            sha256='deadbeef1234' + '0' * 52,
        )
        ServiceRun.objects.create(
            service='send_board_report',
            status='ok',
            message='Weekly digest completed',
        )

    def test_build_executive_report_includes_v330_metrics_and_scoping(self):
        set_current_organization(self.org_a)
        try:
            ctx_admin = build_executive_report(self.org_admin)
        finally:
            set_current_organization(None)
        self.assertEqual(ctx_admin['report_version'], 'v3.3.0')
        self.assertEqual(ctx_admin['nis2_significant_count'], 1)
        self.assertEqual(ctx_admin['nis2_breached_count'], 1)
        self.assertEqual(ctx_admin['expired_contract_vendors'], 1)
        self.assertGreater(ctx_admin['avg_vendor_score'], 0)
        self.assertEqual(ctx_admin['bia_gap_count'], 1)
        self.assertEqual(ctx_admin['rto_exceeds_mtpd_count'], 1)
        self.assertEqual(ctx_admin['audit_findings_overdue'], 1)
        self.assertEqual(ctx_admin['overdue_tickets'], 1)
        self.assertEqual(ctx_admin['checksummed_evidence'], 1)
        self.assertTrue(ctx_admin['chart_vendor_scores'])
        self.assertTrue(ctx_admin['chart_bia'])
        # ServiceRun is platform-only and never exposed to tenant users
        self.assertEqual(ctx_admin['service_health_rows'], [])

        # Tenant B / non-admin must not see Org A records or system ServiceRuns
        set_current_organization(self.org_b)
        try:
            ctx_b = build_executive_report(self.user_b)
        finally:
            set_current_organization(None)
        self.assertEqual(ctx_b['nis2_significant_count'], 0)
        self.assertEqual(ctx_b['total_vendors'], 0)
        self.assertEqual(ctx_b['bia_gap_count'], 0)
        self.assertEqual(ctx_b['open_tickets'], 0)
        self.assertEqual(ctx_b['checksummed_evidence'], 0)
        self.assertEqual(ctx_b['service_health_rows'], [])

    def test_executive_report_html_contains_v330_content_and_true_sla_ladder(self):
        from django.template.loader import render_to_string

        set_current_organization(self.org_a)
        try:
            ctx = build_executive_report(self.org_admin)
        finally:
            set_current_organization(None)
        html = render_to_string('reports/executive_report.html', ctx)

        self.assertIn('v3.3.0', html)
        self.assertIn('img/logo.svg', html)
        self.assertIn('img/watermark_seal.png', html)
        self.assertIn('NIS2 Article 23', html)
        self.assertIn('Third-Party &amp; Vendor Assurance', html)
        self.assertIn('Business Continuity &amp; BIA Readiness', html)
        self.assertIn('CloudHost Alpha', html)
        self.assertIn('AST-9001', html)
        self.assertIn('RSK-', html)
        self.assertIn('High 14 days, Medium 30 days, Low 60 days, and Info/None 90 days', html)
        self.assertNotIn('high within 30, medium within 90, and low within 180', html)

    def test_all_updated_pdf_endpoints_return_valid_pdfs(self):
        # Superadmin cannot access tenant reports
        self.client.force_login(self.superuser)
        self.assertEqual(self.client.get(reverse('core:executive_report')).status_code, 403)

        self.client.force_login(self.org_admin)

        endpoints = [
            reverse('core:executive_report'),
            reverse('risks:list') + '?format=pdf',
            reverse('vulnerabilities:finding_list') + '?format=pdf',
            reverse('assets:list') + '?format=pdf',
            reverse('audits:audit_report', args=[self.audit.pk]),
            reverse('core:data_export', args=['assets']) + '?format=pdf',
        ]
        for url in endpoints:
            with self.subTest(url=url):
                resp = self.client.get(url)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp['Content-Type'], 'application/pdf')
                self.assertTrue(resp.content.startswith(b'%PDF-'))
                self.assertGreater(len(resp.content), 2000)

    def test_audit_report_html_renders_evidence_sha256_and_sla_overdue(self):
        from django.template.loader import render_to_string

        self.evidence.latest_version = self.evidence.versions.first()
        html = render_to_string('reports/audit_report.html', {
            'audit': self.audit,
            'findings': [self.audit_finding],
            'tests': [],
            'evidence_items': [self.evidence],
            'generated_at': timezone.now(),
            'generated_by': self.org_admin,
        })
        self.assertIn('img/logo.svg', html)
        self.assertIn('v3.3.0', html)
        self.assertIn('SLA Overdue', html)
        self.assertIn('deadbeef1234', html)
