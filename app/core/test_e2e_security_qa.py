"""Comprehensive E2E Integration, Multi-Role Functional, and OWASP 2025 Security Tests."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from assets.models import Asset
from audits.models import ActionItem, Audit, AuditFinding, EvidenceItem, ReviewComment
from controls.models import Control
from core.audit_log import AuditLog, get_audit_log_paths, record_audit_event
from core.models import Organization, OrganizationMember, User
from core.safe_http import UnsafeURL, validate_url
from core.updates import CACHE_KEY, check_github_release
from frameworks.models import Framework
from policies.models import Policy
from risks.models import Risk, RiskCategory
from tickets.models import Ticket


class _FakeReleaseResponse:
    def __init__(self, payload: dict):
        self._body = json.dumps(payload).encode('utf-8')

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class MultiTenantEndToEndIntegrationTests(TestCase):
    """Cross-app E2E workflows spanning onboarding, evidence upload, RLS, PDF, and audit logs."""

    @classmethod
    def setUpTestData(cls):
        cls.pw = 'StrongPass!9876'
        cls.superadmin = User.objects.create_superuser('e2e_super', 'e2es@example.com', cls.pw)
        cls.lead = User.objects.create_user(
            'e2e_lead', 'e2el@example.com', cls.pw,
            role=User.ROLE_LEAD_AUDITOR, is_hod=True, account_status='active',
        )
        cls.fw = Framework.objects.create(name='E2E ISO 27001', version='2022')
        cls.cat = RiskCategory.objects.create(name='E2E Security')

        # Second isolated organization to verify PostgreSQL FORCE RLS and media barriers
        cls.other_lead = User.objects.create_user(
            'e2e_other_lead', 'e2eol@example.com', cls.pw,
            role=User.ROLE_LEAD_AUDITOR, is_hod=True, account_status='active',
        )
        cls.org_other = Organization.objects.create(
            name='Other Rival Corp', industry='Retail', created_by_auditor=cls.other_lead,
        )
        cls.dept_other = cls.org_other.get_default_department()
        cls.other_officer = User.objects.create_user(
            'e2e_other_officer', 'e2eoo@example.com', cls.pw,
            role=User.ROLE_COMPLIANCE_OFFICER, department=cls.dept_other,
        )
        OrganizationMember.objects.create(
            user=cls.other_lead, organization=cls.org_other, role_in_org=User.ROLE_LEAD_AUDITOR,
        )
        OrganizationMember.objects.create(
            user=cls.other_officer, organization=cls.org_other, role_in_org=User.ROLE_COMPLIANCE_OFFICER,
        )
        Asset.objects.create(
            name='Rival Secret Vault', criticality=4,
            owner_dept=cls.dept_other, organization=cls.org_other,
            description='Must never leak to Integration Corp.',
        )
        Risk.objects.create(
            title='Rival Secret Risk', category=cls.cat, likelihood=4, impact=5,
            owner_dept=cls.dept_other, organization=cls.org_other,
        )

    def test_full_multitenant_lifecycle_rls_media_pdf_and_forensic_logs(self):
        with tempfile.TemporaryDirectory() as tmp_dir, override_settings(
            MEDIA_ROOT=tmp_dir, AUDIT_LOG_DIR=tmp_dir
        ):
            # 1. Superadmin creates Integration Corp & provisions its Org Admin,
            #    then Org Admin assigns Lead Auditor and invites Assistant + Compliance Officer
            self.client.force_login(self.superadmin)
            resp_org = self.client.post(reverse('core:org_create'), {
                'name': 'Integration Corp',
                'industry': 'FinTech',
                'status': 'active',
                'assigned_frameworks': [self.fw.pk],
            })
            self.assertEqual(resp_org.status_code, 302)
            org = Organization.objects.get(name='Integration Corp')
            dept = org.get_default_department()

            r_oa = self.client.post(reverse('core:platform_create_org_admin'), {
                'organization': str(org.pk),
                'username': 'int_org_admin',
                'email': 'oa@intcorp.example.com',
                'first_name': 'Int',
                'last_name': 'Admin',
                'password': self.pw,
            })
            self.assertEqual(r_oa.status_code, 302)
            int_org_admin = User.objects.get(username='int_org_admin')
            int_org_admin.must_change_password = False
            int_org_admin.save(update_fields=['must_change_password'])

            self.client.force_login(int_org_admin)
            self.client.post(reverse('core:org_members', args=[org.pk]), {
                'action': 'invite_existing',
                'username': self.lead.username,
                'email': self.lead.email,
            })

            r_inv_asst = self.client.post(reverse('core:org_members', args=[org.pk]), {
                'action': 'invite_new',
                'username': 'int_assistant',
                'email': 'asst@intcorp.example.com',
                'first_name': 'Asst',
                'last_name': 'User',
                'role': User.ROLE_AUDIT_ASSISTANT,
                'password': self.pw,
            })
            self.assertEqual(r_inv_asst.status_code, 302)
            r_inv_off = self.client.post(reverse('core:org_members', args=[org.pk]), {
                'action': 'invite_new',
                'username': 'int_officer',
                'email': 'off@intcorp.example.com',
                'first_name': 'Off',
                'last_name': 'User',
                'role': User.ROLE_COMPLIANCE_OFFICER,
                'password': self.pw,
            })
            self.assertEqual(r_inv_off.status_code, 302)

            assistant = User.objects.get(username='int_assistant')
            officer = User.objects.get(username='int_officer')
            User.objects.filter(pk__in=[assistant.pk, officer.pk]).update(must_change_password=False)
            assistant.refresh_from_db()
            officer.refresh_from_db()

            # 2. Lead Auditor creates scoped GRC records inside Integration Corp
            self.client.force_login(self.lead)
            self.client.post(reverse('core:org_switch'), {'organization_id': org.pk})
            asset = Asset.objects.create(
                name='Integration Payment Gateway', criticality=4,
                owner_dept=dept, organization=org, owner_user=officer,
                description='Core payment processor.',
            )
            risk = Risk.objects.create(
                title='Payment Key Exposure', category=self.cat, likelihood=4, impact=5,
                owner_dept=dept, organization=org, owner_user=officer,
            )
            Control.objects.create(
                code='CTL-INT-01', name='HSM Key Rotation',
                owner_dept=dept, organization=org, owner_user=officer,
            )
            audit = Audit.objects.create(
                name='Integration SOC2 Audit', owner_dept=dept, organization=org,
                auditor_lead=self.lead, status='in_progress',
            )
            finding = AuditFinding.objects.create(
                title='Rotate API Signing Keys', audit=audit, owner_dept=dept,
                organization=org, owner_user=officer, status='resolved',
            )
            action = ActionItem.objects.create(
                finding=finding, title='Deploy automated key rotation',
                owner_dept=dept, organization=org, owner_user=officer,
            )
            ticket = Ticket.objects.create(
                title='Verify Key Rotation Cron', owner_dept=dept, organization=org,
                assigned_to=officer,
            )

            # 3. Compliance Officer logs in -> uploads evidence -> verifies SHA256 & media isolation
            self.client.force_login(officer)
            upload = SimpleUploadedFile('soc2_keys_matrix.txt', b'hsm-key-evidence-ok', content_type='text/plain')
            r_ev = self.client.post(reverse('audits:evidence_create'), {
                'title': 'HSM Key Rotation Export',
                'evidence_type': 'export',
                'audit': audit.pk,
                'owner_dept': dept.pk,
                'owner_user': officer.pk,
                'attachment': upload,
                'notes': 'Q4 HSM export',
            })
            self.assertEqual(r_ev.status_code, 302)
            ev = EvidenceItem.objects.get(title='HSM Key Rotation Export', organization=org)
            latest_ver = ev.versions.order_by('-version').first()
            self.assertIsNotNone(latest_ver)
            self.assertEqual(len(latest_ver.sha256), 64)
            self.assertEqual(ev.organization, org)

            media_url = reverse('core:secure_media', args=[ev.attachment.name])
            self.assertEqual(self.client.get(media_url).status_code, 200)

            # Cross-tenant officer gets 404/403 on Integration Corp media
            self.client.force_login(self.other_officer)
            self.assertIn(self.client.get(media_url).status_code, (403, 404))

            # Compliance Officer submits evidence, action, ticket & posts comment
            self.client.force_login(officer)
            self.assertEqual(self.client.post(reverse('audits:evidence_mark_ready', args=[ev.pk])).status_code, 302)
            self.assertEqual(self.client.post(reverse('audits:action_ready', args=[action.pk])).status_code, 302)
            self.assertEqual(
                self.client.post(reverse('tickets:update_status', args=[ticket.pk]), {'status': 'ready_for_review'}).status_code,
                302,
            )
            self.assertEqual(
                self.client.post(reverse('audits:finding_comment', args=[finding.pk]), {'body': 'Key rotation deployed cleanly.'}).status_code,
                302,
            )

            # 4. Audit Assistant performs preliminary review & submits audit for Lead review
            self.client.force_login(assistant)
            self.client.post(reverse('core:org_switch'), {'organization_id': org.pk})
            self.assertEqual(
                self.client.post(reverse('audits:evidence_prelim_review', args=[ev.pk]), {
                    'decision': 'prelim_verified', 'review_notes': 'Checksum verified.',
                }).status_code,
                302,
            )
            self.assertEqual(self.client.post(reverse('audits:audit_submit_review', args=[audit.pk])).status_code, 302)

            # 5. Lead Auditor completes final approvals, sign-off, and generates PDF Executive Report
            self.client.force_login(self.lead)
            self.client.post(reverse('core:org_switch'), {'organization_id': org.pk})
            self.assertEqual(
                self.client.post(reverse('audits:evidence_approve', args=[ev.pk]), {
                    'decision': 'approved', 'approval_notes': 'Signed off.',
                }).status_code,
                302,
            )
            self.assertEqual(
                self.client.post(reverse('audits:finding_verify', args=[finding.pk]), {
                    'decision': 'verified', 'verification_notes': 'Verified in HSM logs.',
                }).status_code,
                302,
            )
            self.assertEqual(
                self.client.post(reverse('audits:audit_sign_off', args=[audit.pk]), {
                    'decision': 'approved', 'sign_off_notes': 'Final sign-off complete.',
                }).status_code,
                302,
            )
            audit.refresh_from_db()
            finding.refresh_from_db()
            ev.refresh_from_db()
            self.assertEqual(audit.status, 'approved')
            self.assertEqual(finding.status, 'closed')
            self.assertEqual(ev.review_status, 'approved')

            pdf_resp = self.client.get(reverse('core:executive_report'))
            self.assertEqual(pdf_resp.status_code, 200)
            self.assertEqual(pdf_resp['Content-Type'], 'application/pdf')
            self.assertTrue(pdf_resp.content.startswith(b'%PDF-'))

            # 6. Direct PostgreSQL FORCE RLS raw-SQL verification (no ORM filter)
            if connection.vendor == 'postgresql':
                with connection.cursor() as cur:
                    try:
                        cur.execute(
                            """
                            SELECT set_config('app.bypass_rls', 'off', false),
                                   set_config('app.user_id', %s, false),
                                   set_config('app.organization_id', %s, false),
                                   set_config('app.department_id', %s, false),
                                   set_config('app.org_read', 'off', false)
                            """,
                            [str(officer.pk), str(org.pk), str(dept.pk)],
                        )
                        cur.execute('SELECT name FROM assets_asset')
                        visible_assets = [r[0] for r in cur.fetchall()]
                        self.assertIn(asset.name, visible_assets)
                        self.assertNotIn('Rival Secret Vault', visible_assets)

                        cur.execute('SELECT title FROM risks_risk')
                        visible_risks = [r[0] for r in cur.fetchall()]
                        self.assertIn(risk.title, visible_risks)
                        self.assertNotIn('Rival Secret Risk', visible_risks)

                        cur.execute('SELECT count(*) FROM core_auditlog')
                        self.assertEqual(cur.fetchone()[0], 0)
                    finally:
                        cur.execute(
                            "SELECT set_config('app.bypass_rls', 'on', false), "
                            "set_config('app.user_id', '', false), "
                            "set_config('app.organization_id', '', false), "
                            "set_config('app.department_id', '', false)"
                        )

            # 7. Forensic Audit Logs persisted in DB & rotating disk files
            self.assertTrue(AuditLog.objects.filter(organization=org).exists())
            log_path, jsonl_path = get_audit_log_paths()
            self.assertTrue(log_path.exists())
            self.assertTrue(jsonl_path.exists())


class MultiRoleFunctionalTests(TestCase):
    """Functional tests covering Superadmin lifecycle, Portfolio filters, Policy transitions & Updater."""

    @classmethod
    def setUpTestData(cls):
        cls.pw = 'StrongPass!9876'
        cls.superadmin = User.objects.create_superuser('fn_super', 'fns@example.com', cls.pw)
        cls.lead = User.objects.create_user(
            'fn_lead', 'fnl@example.com', cls.pw,
            role=User.ROLE_LEAD_AUDITOR, is_hod=True, account_status='active',
        )
        cls.org_a = Organization.objects.create(
            name='Func Alpha Bank', industry='Banking', status='active', created_by_auditor=cls.lead,
        )
        cls.org_b = Organization.objects.create(
            name='Func Beta Clinic', industry='Healthcare', status='onboarding', created_by_auditor=cls.lead,
        )
        cls.dept_a = cls.org_a.get_default_department()
        cls.officer_a = User.objects.create_user(
            'fn_officer_a', 'fnoa@example.com', cls.pw,
            role=User.ROLE_COMPLIANCE_OFFICER, department=cls.dept_a,
        )
        OrganizationMember.objects.create(user=cls.lead, organization=cls.org_a, role_in_org=User.ROLE_LEAD_AUDITOR)
        OrganizationMember.objects.create(user=cls.lead, organization=cls.org_b, role_in_org=User.ROLE_LEAD_AUDITOR)
        OrganizationMember.objects.create(user=cls.officer_a, organization=cls.org_a, role_in_org=User.ROLE_COMPLIANCE_OFFICER)
        cls.policy_a = Policy.objects.create(
            code='POL-FN-1', title='Func InfoSec Policy',
            owner_dept=cls.dept_a, organization=cls.org_a, status='draft',
        )

    def test_superadmin_org_admin_lifecycle_blocks_and_reenables_login(self):
        # Superadmin creates Org + Org Admin cleanly, while legacy Lead Auditor endpoint is removed (404)
        self.client.force_login(self.superadmin)
        self.assertEqual(
            self.client.post('/platform/auditors/new/', {
                'username': 'blocked_auditor', 'password': self.pw,
            }).status_code,
            404,
        )
        create_resp = self.client.post(reverse('core:platform_create_org_admin'), {
            'organization': str(self.org_a.pk),
            'username': 'new_org_admin_fn',
            'email': 'newoa@example.com',
            'first_name': 'New',
            'last_name': 'OrgAdmin',
            'password': self.pw,
        })
        self.assertEqual(create_resp.status_code, 302)
        oa = User.objects.get(username='new_org_admin_fn')
        self.assertEqual(oa.role, User.ROLE_ORG_ADMIN)

        # Suspend -> login rejected
        self.client.post(reverse('core:platform_auditor_action', args=[oa.pk]), {'action': 'suspend'})
        self.client.logout()
        bad_login = self.client.post(reverse('login'), {'username': 'new_org_admin_fn', 'password': self.pw})
        self.assertEqual(bad_login.status_code, 200)
        self.assertFalse(bad_login.wsgi_request.user.is_authenticated)

        # Reactivate & clear forced password rotation -> login succeeds to Org Portal (/)
        self.client.force_login(self.superadmin)
        self.client.post(reverse('core:platform_auditor_action', args=[oa.pk]), {'action': 'reactivate'})
        oa.refresh_from_db()
        oa.must_change_password = False
        oa.save(update_fields=['must_change_password'])
        self.client.logout()
        ok_login = self.client.post(reverse('login'), {'username': 'new_org_admin_fn', 'password': self.pw})
        self.assertRedirects(ok_login, reverse('core:dashboard'), fetch_redirect_response=False)

    def test_portfolio_filters_and_policy_transition_workflow(self):
        self.client.force_login(self.lead)
        resp = self.client.get(reverse('core:portfolio'), {'q': 'Beta', 'status': 'onboarding'})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Func Beta Clinic')
        self.assertNotContains(resp, 'Func Alpha Bank')

        # Compliance officer submits draft policy -> review; cannot self-approve; Lead approves
        self.client.force_login(self.officer_a)
        self.assertEqual(
            self.client.post(reverse('policies:transition', args=[self.policy_a.pk]), {'action': 'submit_review'}).status_code,
            302,
        )
        self.policy_a.refresh_from_db()
        self.assertEqual(self.policy_a.status, 'review')
        self.assertEqual(
            self.client.post(reverse('policies:transition', args=[self.policy_a.pk]), {'action': 'approve'}).status_code,
            403,
        )

        self.client.force_login(self.lead)
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk})
        self.assertEqual(
            self.client.post(reverse('policies:transition', args=[self.policy_a.pk]), {'action': 'approve'}).status_code,
            302,
        )
        self.policy_a.refresh_from_db()
        self.assertEqual(self.policy_a.status, 'approved')


class OWASP2025SecurityTests(TestCase):
    """Security test suite covering OWASP Top 10:2025 (A01, A02, A04, A05, A07, A09, A10)."""

    @classmethod
    def setUpTestData(cls):
        cls.pw = 'StrongPass!9876'
        cls.superadmin = User.objects.create_superuser('sec25_super', 's25@example.com', cls.pw)
        cls.lead = User.objects.create_user(
            'sec25_lead', 'l25@example.com', cls.pw,
            role=User.ROLE_LEAD_AUDITOR, is_hod=True,
        )
        cls.org_a = Organization.objects.create(name='Sec Org A', industry='FinTech', created_by_auditor=cls.lead)
        cls.org_b = Organization.objects.create(name='Sec Org B', industry='Health', created_by_auditor=cls.lead)
        cls.dept_a = cls.org_a.get_default_department()
        cls.dept_b = cls.org_b.get_default_department()
        cls.officer_a = User.objects.create_user(
            'sec25_off_a', 'oa25@example.com', cls.pw,
            role=User.ROLE_COMPLIANCE_OFFICER, department=cls.dept_a,
        )
        cls.assistant_a = User.objects.create_user(
            'sec25_asst_a', 'aa25@example.com', cls.pw,
            role=User.ROLE_AUDIT_ASSISTANT,
        )
        OrganizationMember.objects.create(user=cls.lead, organization=cls.org_a, role_in_org=User.ROLE_LEAD_AUDITOR)
        OrganizationMember.objects.create(user=cls.lead, organization=cls.org_b, role_in_org=User.ROLE_LEAD_AUDITOR)
        OrganizationMember.objects.create(user=cls.assistant_a, organization=cls.org_a, role_in_org=User.ROLE_AUDIT_ASSISTANT)
        OrganizationMember.objects.create(user=cls.officer_a, organization=cls.org_a, role_in_org=User.ROLE_COMPLIANCE_OFFICER)

        cls.cat = RiskCategory.objects.create(name='Sec Cat')
        cls.audit_a = Audit.objects.create(name='Audit A', owner_dept=cls.dept_a, organization=cls.org_a)
        cls.audit_b = Audit.objects.create(name='Audit B', owner_dept=cls.dept_b, organization=cls.org_b)
        cls.finding_a = AuditFinding.objects.create(title='Finding A', audit=cls.audit_a, owner_dept=cls.dept_a, organization=cls.org_a)
        cls.risk_b = Risk.objects.create(title='Risk B', category=cls.cat, likelihood=4, impact=4, owner_dept=cls.dept_b, organization=cls.org_b)
        cls.ticket_b = Ticket.objects.create(title='Ticket B', owner_dept=cls.dept_b, organization=cls.org_b)

    def test_a01_idor_cross_tenant_open_redirect_and_ssrf(self):
        # Cross-tenant IDOR across multiple object types & org admin routes
        self.client.force_login(self.assistant_a)
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk})
        self.assertEqual(self.client.get(reverse('risks:detail', args=[self.risk_b.pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse('audits:detail', args=[self.audit_b.pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse('tickets:detail', args=[self.ticket_b.pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse('core:org_members', args=[self.org_b.pk])).status_code, 403)
        self.assertEqual(self.client.get(reverse('core:org_frameworks', args=[self.org_b.pk])).status_code, 403)
        self.assertEqual(self.client.get(reverse('core:org_update', args=[self.org_b.pk])).status_code, 403)

        # Open redirect attempts are rejected and fall back to safe internal routes
        self.client.force_login(self.lead)
        r_redir = self.client.post(reverse('core:org_switch'), {
            'organization_id': self.org_a.pk,
            'next': 'https://evil.example/phish',
        })
        self.assertEqual(r_redir.status_code, 302)
        self.assertEqual(r_redir['Location'], reverse('core:dashboard'))

        org_admin_a = User.objects.create_user(
            'sec25_oa_a', 'oaa25@example.com', self.pw,
            role=User.ROLE_ORG_ADMIN, department=self.dept_a, is_hod=True,
        )
        OrganizationMember.objects.create(user=org_admin_a, organization=self.org_a, role_in_org=User.ROLE_ORG_ADMIN)
        self.client.force_login(org_admin_a)
        cache.delete(CACHE_KEY)
        with patch('core.updates.urlopen', return_value=_FakeReleaseResponse({'tag_name': 'v4.1.0', 'name': 'v4.1.0'})):
            r_upd = self.client.post(reverse('core:system_updates_check'), {'next': '//evil.example/steal'})
        self.assertEqual(r_upd.status_code, 302)
        self.assertEqual(r_upd['Location'], reverse('core:system_updates'))

        # SSRF validation blocks loopback, metadata, RFC1918, and file:// URIs
        for bad_url in (
            'http://127.0.0.1/admin',
            'https://169.254.169.254/latest/meta-data/',
            'https://10.0.0.5/internal',
            'file:///etc/passwd',
            'https://user:pass@services.nvd.nist.gov/',
        ):
            with self.assertRaises(UnsafeURL):
                validate_url(bad_url)

    def test_a02_security_headers_and_admin_lockdown(self):
        self.client.force_login(self.officer_a)
        resp = self.client.get(reverse('core:dashboard'))
        self.assertEqual(resp.status_code, 200)
        csp = resp.headers.get('Content-Security-Policy', '')
        self.assertIn("object-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("'nonce-", csp)
        self.assertEqual(resp.headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertEqual(resp.headers.get('X-Frame-Options'), 'DENY')
        self.assertEqual(resp.headers.get('Referrer-Policy'), 'same-origin')
        self.assertIn('camera=()', resp.headers.get('Permissions-Policy', ''))
        self.assertIn('no-store', resp.headers.get('Cache-Control', ''))

        # Non-superadmins cannot access /admin/
        for user in (self.lead, self.assistant_a, self.officer_a):
            self.client.force_login(user)
            adm = self.client.get('/admin/', follow=False)
            self.assertIn(adm.status_code, (302, 403))
            if adm.status_code == 302:
                self.assertIn('/admin/login/', adm['Location'])

    def test_a04_a07_csrf_and_session_revocation(self):
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.lead)
        self.assertEqual(
            csrf_client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk}).status_code,
            403,
        )
        self.assertEqual(csrf_client.post(reverse('core:org_exit')).status_code, 403)

        # Revoking sessions immediately invalidates active session
        self.client.force_login(self.officer_a)
        self.assertEqual(self.client.get(reverse('core:dashboard')).status_code, 200)
        self.officer_a.revoke_sessions()
        r_after = self.client.get(reverse('core:dashboard'))
        self.assertEqual(r_after.status_code, 302)
        self.assertIn('/login/', r_after['Location'])

    def test_a05_xss_csv_formula_and_malicious_upload_blocked(self):
        self.client.force_login(self.lead)
        self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk})
        xss_org = Organization.objects.create(
            name='<script>alert("xss")</script>', industry='Tech', created_by_auditor=self.lead,
        )
        port = self.client.get(reverse('core:portfolio'))
        self.assertNotContains(port, '<script>alert("xss")</script>', html=False)
        self.assertContains(port, '&lt;script&gt;alert(', html=False)

        # CSV formula injection neutralized in org-scoped audit log export
        xss_admin = User.objects.create_user(
            'xss_oa', 'xssoa@example.com', self.pw,
            role=User.ROLE_ORG_ADMIN, department=xss_org.get_default_department(), is_hod=True,
        )
        OrganizationMember.objects.create(user=xss_admin, organization=xss_org, role_in_org=User.ROLE_ORG_ADMIN)
        record_audit_event(
            action='updated',
            actor=xss_admin,
            app_label='core',
            model_name='organization',
            model_label='Organization',
            object_id=str(xss_org.pk),
            object_repr='=CMD|" /C calc"!A0',
            organization=xss_org,
            summary='=HYPERLINK("http://evil.example","click")',
        )
        self.client.force_login(xss_admin)
        csv_resp = self.client.get(reverse('core:history_export'))
        self.assertEqual(csv_resp.status_code, 200)
        body = csv_resp.content.decode('utf-8')
        self.assertNotIn(',=CMD|', body)
        self.assertIn("'=CMD|", body)

        # Malicious upload types (.php / .html / .exe) rejected cleanly on evidence upload
        self.client.force_login(self.officer_a)
        for bad_name, content in (
            ('shell.php', b'<?php system($_GET["c"]); ?>'),
            ('payload.html', b'<script>alert(1)</script>'),
            ('../../evil.exe', b'MZ\x90\x00'),
        ):
            bad_file = SimpleUploadedFile(bad_name, content, content_type='application/octet-stream')
            r_bad = self.client.post(reverse('audits:evidence_create'), {
                'title': f'Bad upload {bad_name}',
                'evidence_type': 'screenshot',
                'audit': self.audit_a.pk,
                'owner_dept': self.dept_a.pk,
                'attachment': bad_file,
            })
            self.assertEqual(r_bad.status_code, 200)
            self.assertFalse(EvidenceItem.objects.filter(title=f'Bad upload {bad_name}').exists())

    def test_a09_a10_log_redaction_and_fail_closed_inputs(self):
        entry = record_audit_event(
            action='updated',
            actor=self.superadmin,
            app_label='core',
            model_name='user',
            model_label='User',
            object_id='1',
            object_repr='secret-user',
            summary='Bearer supersecrettoken12345 updated',
        )
        self.assertIsNotNone(entry)
        self.assertNotIn('supersecrettoken12345', entry.summary)

        self.client.force_login(self.officer_a)
        self.assertEqual(self.client.get(reverse('audits:action_list'), {'priority': '999'}).status_code, 400)
        self.assertEqual(self.client.get(reverse('audits:action_list'), {'priority': 'notanint'}).status_code, 400)
        self.assertEqual(self.client.get(reverse('assets:list'), {'org': 'invalid'}).status_code, 403)
