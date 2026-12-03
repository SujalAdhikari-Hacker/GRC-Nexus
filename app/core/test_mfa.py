"""Tests for 2FA opt-in (all roles), offline QR code SVG, self-removal, and Superadmin removal."""
import xml.etree.ElementTree as ET

from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse

from core.audit_log import AuditLog
from core.mfa import build_qr_svg, totp_code
from core.models import Department, Organization, OrganizationMember, User, UserMFA


class TwoFactorAllRolesTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name='MFA Client Org', industry='Banking')
        cls.dept = Department.objects.create(name='Risk & Compliance', organization=cls.org)
        cls.password = 'VeryStrong-MFA-Pass-2026!'

        cls.superadmin = User.objects.create_user(
            username='mfa_superadmin',
            password=cls.password,
            role=User.ROLE_SUPERADMIN,
            is_superuser=True,
            is_staff=True,
            email='super@example.com',
        )
        cls.lead_auditor = User.objects.create_user(
            username='mfa_lead_auditor',
            password=cls.password,
            role=User.ROLE_LEAD_AUDITOR,
            department=cls.dept,
            email='lead@example.com',
        )
        OrganizationMember.objects.create(
            user=cls.lead_auditor, organization=cls.org, role_in_org=User.ROLE_LEAD_AUDITOR,
        )
        cls.audit_assistant = User.objects.create_user(
            username='mfa_audit_assistant',
            password=cls.password,
            role=User.ROLE_AUDIT_ASSISTANT,
            department=cls.dept,
            email='assistant@example.com',
        )
        OrganizationMember.objects.create(
            user=cls.audit_assistant, organization=cls.org, role_in_org=User.ROLE_AUDIT_ASSISTANT,
        )
        cls.compliance_officer = User.objects.create_user(
            username='mfa_compliance_officer',
            password=cls.password,
            role=User.ROLE_COMPLIANCE_OFFICER,
            department=cls.dept,
            email='co@example.com',
        )
        OrganizationMember.objects.create(
            user=cls.compliance_officer, organization=cls.org, role_in_org=User.ROLE_COMPLIANCE_OFFICER,
        )

    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_qr_svg_is_valid_offline_svg_for_short_and_long_uris(self):
        for uri in (
            'otpauth://totp/GRC%20Nexus:user?secret=JBSWY3DPEHPK3PXP&issuer=GRC+Nexus',
            'otpauth://totp/GRC%20Nexus:long_enterprise_auditor%40client.example.com?secret=MFRGGZDFMZTWQ2LKNNWG23TPOBXW4ZLTMFWWK3TT&issuer=GRC+Nexus+Platform&algorithm=SHA1&digits=6&period=30',
        ):
            svg = build_qr_svg(uri)
            self.assertNotIn('<script', svg.lower())
            self.assertNotIn('href=', svg.lower())
            self.assertNotIn('http://', svg.lower().replace('http://www.w3.org/2000/svg', ''))
            self.assertNotIn('https://', svg.lower())
            root = ET.fromstring(svg)
            self.assertTrue(root.tag.endswith('svg'))
            rects = root.findall('.//{http://www.w3.org/2000/svg}rect')
            self.assertGreater(len(rects), 50)

    def test_all_four_roles_can_opt_in_verify_and_remove_2fa(self):
        role_cases = [
            (self.superadmin, reverse('core:platform_dashboard')),
            (self.lead_auditor, reverse('core:portfolio')),
            (self.audit_assistant, reverse('core:portfolio')),
            (self.compliance_officer, reverse('core:dashboard')),
        ]
        for account, expected_landing in role_cases:
            with self.subTest(role=account.role):
                self.client.force_login(account)
                settings_resp = self.client.get(reverse('core:settings'))
                self.assertEqual(settings_resp.status_code, 200)
                self.assertContains(settings_resp, 'Enable 2FA')
                self.assertContains(settings_resp, 'Two-Factor Auth (2FA)')

                setup_resp = self.client.get(reverse('core:mfa_setup'))
                self.assertEqual(setup_resp.status_code, 200)
                self.assertContains(setup_resp, '<svg')
                secret = setup_resp.context['secret']

                enable_resp = self.client.post(
                    reverse('core:mfa_setup'), {'code': totp_code(secret)},
                )
                self.assertEqual(enable_resp.status_code, 200)
                self.assertContains(enable_resp, 'Save your backup codes')
                self.assertTrue(UserMFA.objects.filter(user=account, enabled=True).exists())

                # Settings & user menu reflect enabled state and offer Remove 2FA
                settings_on = self.client.get(reverse('core:settings'))
                self.assertContains(settings_on, 'Remove 2FA')

                # Fresh sign-in prompts for 2FA and lands on role-specific home
                self.client.logout()
                login_resp = self.client.post(reverse('login'), {
                    'username': account.username,
                    'password': self.password,
                })
                self.assertRedirects(login_resp, reverse('core:mfa_verify'), fetch_redirect_response=False)

                verify_resp = self.client.post(
                    reverse('core:mfa_verify'), {'code': totp_code(secret)},
                )
                self.assertRedirects(verify_resp, expected_landing, fetch_redirect_response=False)

                # User removes their own 2FA
                disable_resp = self.client.post(
                    reverse('core:mfa_disable'),
                    {'password': self.password, 'code': totp_code(secret)},
                )
                self.assertRedirects(disable_resp, reverse('core:settings'), fetch_redirect_response=False)
                self.assertFalse(UserMFA.objects.filter(user=account).exists())

                # Subsequent sign-in skips 2FA challenge
                self.client.logout()
                plain_login = self.client.post(reverse('login'), {
                    'username': account.username,
                    'password': self.password,
                })
                self.assertRedirects(plain_login, expected_landing, fetch_redirect_response=False)
                self.client.logout()

    def test_reset_secret_and_blank_code_handling(self):
        self.client.force_login(self.compliance_officer)
        r1 = self.client.get(reverse('core:mfa_setup'))
        old_secret = r1.context['secret']

        r_reset = self.client.post(reverse('core:mfa_setup'), {'action': 'reset_secret'})
        self.assertEqual(r_reset.status_code, 200)
        new_secret = r_reset.context['secret']
        self.assertNotEqual(old_secret, new_secret)
        self.assertFalse(UserMFA.objects.get(user=self.compliance_officer).enabled)

        # Blank code does not raise HTTP 400 — renders friendly error message
        r_blank = self.client.post(reverse('core:mfa_setup'), {'code': '   '})
        self.assertEqual(r_blank.status_code, 200)
        self.assertContains(r_blank, 'not valid')

    def test_superadmin_can_remove_user_2fa_and_non_superadmins_are_blocked(self):
        self.client.force_login(self.compliance_officer)
        setup = self.client.get(reverse('core:mfa_setup'))
        secret = setup.context['secret']
        self.client.post(reverse('core:mfa_setup'), {'code': totp_code(secret)})
        self.assertTrue(UserMFA.objects.filter(user=self.compliance_officer, enabled=True).exists())

        remove_url = reverse('core:user_remove_mfa', kwargs={'pk': self.compliance_officer.pk})

        # Non-superadmins cannot remove another user's 2FA
        for actor in (self.compliance_officer, self.audit_assistant, self.lead_auditor):
            self.client.force_login(actor)
            resp_denied = self.client.post(remove_url)
            self.assertEqual(resp_denied.status_code, 403)
        self.assertTrue(UserMFA.objects.filter(user=self.compliance_officer, enabled=True).exists())

        # Org Admin sees Remove 2FA in users_list and user_form and can remove it; Superadmin is blocked
        org_admin = User.objects.create_user(
            username='mfa_org_admin',
            email='mfa_oa@example.com',
            password=self.password,
            role=User.ROLE_ORG_ADMIN,
            department=self.dept,
            is_hod=True,
        )
        OrganizationMember.objects.create(
            user=org_admin,
            organization=self.org,
            role_in_org=User.ROLE_ORG_ADMIN,
        )
        self.client.force_login(self.superadmin)
        self.assertEqual(self.client.post(remove_url).status_code, 403)

        self.client.force_login(org_admin)
        list_resp = self.client.get(reverse('core:users_list'))
        self.assertEqual(list_resp.status_code, 200)
        self.assertContains(list_resp, f'Remove 2FA for {self.compliance_officer.username}')

        edit_resp = self.client.get(reverse('core:user_update', kwargs={'pk': self.compliance_officer.pk}))
        self.assertEqual(edit_resp.status_code, 200)
        self.assertContains(edit_resp, 'Remove 2FA for User')

        old_nonce = User.objects.get(pk=self.compliance_officer.pk).session_nonce
        rm_resp = self.client.post(remove_url)
        self.assertRedirects(rm_resp, reverse('core:users_list'), fetch_redirect_response=False)
        self.assertFalse(UserMFA.objects.filter(user=self.compliance_officer).exists())
        self.compliance_officer.refresh_from_db()
        self.assertNotEqual(self.compliance_officer.session_nonce, old_nonce)
        self.assertTrue(
            AuditLog.objects.filter(
                action='deleted',
                model_name='usermfa',
                object_id=str(self.compliance_officer.pk),
            ).exists()
        )

    def test_org_admin_cannot_select_mfa_secrets_directly_under_rls(self):
        from django.db import connection
        from core.middleware import RLSMiddleware

        UserMFA.objects.create(
            user=self.compliance_officer,
            secret='JBSWY3DPEHPK3PXP',
            enabled=True,
        )
        org_admin = User.objects.create_user(
            username='mfa_rls_org_admin',
            email='mfa_rls@example.com',
            password=self.password,
            role=User.ROLE_ORG_ADMIN,
            department=self.dept,
            is_hod=True,
        )
        OrganizationMember.objects.create(
            user=org_admin,
            organization=self.org,
            role_in_org=User.ROLE_ORG_ADMIN,
        )
        if connection.vendor != 'postgresql':
            return
        RLSMiddleware._set_context(
            'off', str(self.dept.pk), str(org_admin.pk), 'on', str(self.org.pk), 'on',
        )
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    'SELECT secret FROM core_usermfa WHERE user_id = %s',
                    [self.compliance_officer.pk],
                )
                self.assertEqual(cursor.fetchall(), [])
                cursor.execute(
                    'SELECT user_id, enabled FROM grc_org_mfa_status(%s)',
                    [self.org.pk],
                )
                rows = cursor.fetchall()
                self.assertEqual(rows, [(self.compliance_officer.pk, True)])
        finally:
            RLSMiddleware._set_context('on', '', '', 'off', '', 'off')
