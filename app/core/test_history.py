"""Tests for the superadmin-only forensic Audit Log (DB + rotating disk log files)."""
import json
import tempfile
from pathlib import Path

from django.test import TestCase, override_settings
from django.urls import reverse

from assets.models import Asset, AssetCategory
from core.audit_log import AuditLog
from core.models import Department, Organization, OrganizationMember, User


class ChangeLogTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name='CL Org A')
        cls.other_org = Organization.objects.create(name='CL Org B')
        cls.dept = Department.objects.create(name='CL Dept', organization=cls.org)
        cls.other = Department.objects.create(name='CL Other', organization=cls.other_org)
        cls.audit_dept = Department.objects.create(
            name='CL Audit Dept', organization=cls.org, has_org_read_oversight=True,
        )
        cls.plain = User.objects.create_user(
            'clplain', 'clp@example.com', 'OldPass!123', department=cls.dept,
        )
        OrganizationMember.objects.create(user=cls.plain, organization=cls.org, role_in_org=User.ROLE_COMPLIANCE_OFFICER)
        cls.hod = User.objects.create_user(
            'clhod', 'clh@example.com', 'OldPass!123', department=cls.dept, is_hod=True,
        )
        OrganizationMember.objects.create(user=cls.hod, organization=cls.org, role_in_org=User.ROLE_COMPLIANCE_OFFICER)
        cls.audit_hod = User.objects.create_user(
            'claud', 'cla@example.com', 'OldPass!123', department=cls.audit_dept, is_hod=True,
        )
        OrganizationMember.objects.create(user=cls.audit_hod, organization=cls.org, role_in_org=User.ROLE_COMPLIANCE_OFFICER)
        cls.org_admin = User.objects.create_user(
            'clorgadmin', 'cloa@example.com', 'AdminPass!123',
            role=User.ROLE_ORG_ADMIN, department=cls.dept, is_hod=True,
        )
        OrganizationMember.objects.create(user=cls.org_admin, organization=cls.org, role_in_org=User.ROLE_ORG_ADMIN)
        cls.superuser = User.objects.create_superuser(
            'clsu', 'cls@example.com', 'SuperPass!123',
        )
        cls.category, _ = AssetCategory.objects.get_or_create(name='Server')

    def test_only_org_admin_can_access_audit_logs_and_exports(self):
        # Anonymous redirects to login
        self.assertEqual(self.client.get('/history/').status_code, 302)
        self.assertEqual(self.client.get('/history/export/?format=csv').status_code, 302)

        # Standard staff, single-dept HOD, org-read Audit HOD, and Superadmin are all forbidden
        for u in (self.plain, self.hod, self.audit_hod, self.superuser):
            self.client.force_login(u)
            self.assertEqual(self.client.get('/history/').status_code, 403, u.username)
            self.assertEqual(
                self.client.get('/history/export/?format=csv').status_code, 403, u.username,
            )

        # Organization Admin sees org-scoped Audit Logs & nav link
        self.client.force_login(self.org_admin)
        resp = self.client.get('/history/')
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Forensic Audit Logs')
        self.assertContains(resp, 'Audit Logs')

    def test_detailed_who_what_where_how_when_and_file_logging(self):
        with tempfile.TemporaryDirectory() as tmpdir, override_settings(AUDIT_LOG_DIR=tmpdir):
            self.client.force_login(self.hod)

            # Create an Asset via Web UI
            create_resp = self.client.post(
                reverse('assets:create'),
                {
                    'name': 'Audit Target Server',
                    'asset_type': 'hardware',
                    'hosting': 'on_prem',
                    'classification': 'internal',
                    'environment': 'production',
                    'owner_dept': self.dept.pk,
                    'is_active': 'on',
                    'criticality': 2,
                    'confidentiality': 2,
                    'integrity': 2,
                    'availability': 2,
                    'value': '1000.00',
                    'category': self.category.pk,
                    'description': 'Primary production server monitored by audit log tests.',
                },
                HTTP_USER_AGENT='Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0',
            )
            self.assertEqual(create_resp.status_code, 302)
            asset = Asset.objects.get(name='Audit Target Server')

            # Edit the Asset via Web UI to capture exact field-level before -> after diff
            update_resp = self.client.post(
                reverse('assets:update', args=[asset.pk]),
                {
                    'name': 'Audit Target Server Renamed',
                    'asset_type': 'hardware',
                    'hosting': 'on_prem',
                    'classification': 'confidential',
                    'environment': 'production',
                    'owner_dept': self.dept.pk,
                    'is_active': 'on',
                    'criticality': 4,
                    'confidentiality': 3,
                    'integrity': 3,
                    'availability': 3,
                    'value': '2500.00',
                    'category': self.category.pk,
                    'description': 'Updated production server description for diff test.',
                },
                HTTP_USER_AGENT='Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0',
            )
            self.assertEqual(update_resp.status_code, 302)

            upd_log = AuditLog.objects.filter(
                action='updated', app_label='assets', model_name='asset', object_id=str(asset.pk),
            ).first()
            self.assertIsNotNone(upd_log)
            self.assertEqual(upd_log.actor_username, 'clhod')
            self.assertEqual(upd_log.actor_role, 'HOD')
            self.assertEqual(upd_log.actor_department, 'CL Dept')
            self.assertEqual(upd_log.record_department, 'CL Dept')
            self.assertEqual(upd_log.http_method, 'POST')
            self.assertEqual(upd_log.path, reverse('assets:update', args=[asset.pk]))
            self.assertEqual(upd_log.source, 'web')
            self.assertTrue(upd_log.request_id)
            self.assertEqual(upd_log.short_user_agent, 'Chrome / Windows')

            changed_fields = {c['field']: c for c in upd_log.changes}
            self.assertIn('name', changed_fields)
            self.assertEqual(changed_fields['name']['old'], 'Audit Target Server')
            self.assertEqual(changed_fields['name']['new'], 'Audit Target Server Renamed')
            self.assertIn('criticality', changed_fields)

            # Verify rotating disk files written with both human-readable and JSONL entries
            log_file = Path(tmpdir) / 'audit_trail.log'
            jsonl_file = Path(tmpdir) / 'audit_trail.jsonl'
            self.assertTrue(log_file.exists())
            self.assertTrue(jsonl_file.exists())

            log_text = log_file.read_text(encoding='utf-8')
            self.assertIn('WHO=clhod (HOD | CL Dept)', log_text)
            self.assertIn('Audit Target Server -> Audit Target Server Renamed', log_text)
            self.assertIn(f'WHERE=POST /assets/{asset.pk}/edit/', log_text)

            jsonl_records = [
                json.loads(line)
                for line in jsonl_file.read_text(encoding='utf-8').splitlines()
                if line.strip()
            ]
            self.assertTrue(any(
                r['action'] == 'updated' and r['who']['username'] == 'clhod'
                and r['what']['object_id'] == str(asset.pk)
                for r in jsonl_records
            ))

            # Org Admin can filter & view org field diffs in UI and download CSV/.log/.jsonl
            self.client.force_login(self.org_admin)
            ui = self.client.get('/history/', {
                'actor': 'clhod', 'model': 'assets.asset', 'action': 'updated',
            })
            self.assertEqual(ui.status_code, 200)
            self.assertContains(ui, 'Audit Target Server')
            self.assertContains(ui, 'Audit Target Server Renamed')

            for fmt in ('csv', 'log', 'jsonl'):
                exp = self.client.get('/history/export/', {'format': fmt})
                self.assertEqual(exp.status_code, 200, fmt)
                body = b''.join(exp.streaming_content) if getattr(exp, 'streaming', False) else exp.content
                self.assertIn(b'Audit Target Server Renamed', body)

    def test_auth_events_and_sensitive_field_redaction(self):
        with tempfile.TemporaryDirectory() as tmpdir, override_settings(AUDIT_LOG_DIR=tmpdir):
            # Failed sign-in + successful sign-in + sign-out
            self.client.post(reverse('login'), {'username': 'clplain', 'password': 'WrongPassword999'})
            failed = AuditLog.objects.filter(action='login_failed', actor_username='clplain').first()
            self.assertIsNotNone(failed)

            self.client.force_login(self.org_admin)
            # Reset plain user's password in-app — secret must NEVER appear in AuditLog or files
            secret_pw = 'UltraS3cret!Pass987'
            self.client.post(
                reverse('core:user_reset_password', args=[self.plain.pk]),
                {'new_password1': secret_pw, 'new_password2': secret_pw},
            )
            reset_evt = AuditLog.objects.filter(action='password_reset', object_id=str(self.plain.pk)).first()
            self.assertIsNotNone(reset_evt)

            log_text = (Path(tmpdir) / 'audit_trail.log').read_text(encoding='utf-8')
            self.assertNotIn(secret_pw, log_text)
            self.assertNotIn('WrongPassword999', log_text)
            for row in AuditLog.objects.all():
                self.assertNotIn(secret_pw, json.dumps(row.changes))
                self.assertNotIn('WrongPassword999', json.dumps(row.changes))

    def test_search_and_delete_capture(self):
        with tempfile.TemporaryDirectory() as tmpdir, override_settings(AUDIT_LOG_DIR=tmpdir):
            asset = Asset.objects.create(
                name='Zebra-searchable', owner_dept=self.dept, organization=self.org, category=self.category,
            )
            Asset.objects.create(
                name='OtherOrg-hidden', owner_dept=self.other, organization=self.other_org, category=self.category,
            )
            pk = asset.pk
            asset.delete()
            self.assertTrue(AuditLog.objects.filter(action='deleted', object_id=str(pk)).exists())

            self.client.force_login(self.org_admin)
            resp = self.client.get('/history/', {'q': 'Zebra'})
            self.assertEqual(resp.status_code, 200)
            self.assertContains(resp, 'Zebra-searchable')
            self.assertNotContains(self.client.get('/history/'), 'OtherOrg-hidden')
            empty = self.client.get('/history/', {'q': 'no-such-record-name-123'})
            self.assertFalse(empty.context['entries'])
            self.assertContains(empty, 'No audit events match')
