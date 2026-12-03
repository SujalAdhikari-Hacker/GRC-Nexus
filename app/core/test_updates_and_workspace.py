"""Tests for GitHub Releases update checker and strict two-layer workspace flow."""
from __future__ import annotations

import io
import json
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse

from core.models import Organization, OrganizationMember, User
from core.settings_model import UserPreference
from core.updates import CACHE_KEY, check_github_release, is_newer_version, parse_semver


class _FakeHTTPResponse:
    def __init__(self, payload: dict | list):
        self._body = json.dumps(payload).encode('utf-8')

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class GitHubUpdateCheckerTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.pw = 'StrongPass!9876'
        cls.superadmin = User.objects.create_superuser('upd_super', 'upds@example.com', cls.pw)
        cls.org = Organization.objects.create(name='Updates Org', industry='Tech')
        cls.dept = cls.org.get_default_department()
        cls.org_admin = User.objects.create_user(
            'upd_org_admin', 'updoa@example.com', cls.pw,
            role=User.ROLE_ORG_ADMIN, department=cls.dept, is_hod=True,
        )
        OrganizationMember.objects.create(
            user=cls.org_admin, organization=cls.org, role_in_org=User.ROLE_ORG_ADMIN,
        )
        cls.lead = User.objects.create_user(
            'upd_lead', 'updl@example.com', cls.pw,
            role=User.ROLE_LEAD_AUDITOR, is_hod=True,
        )

    def setUp(self):
        cache.delete(CACHE_KEY)

    def test_semver_comparison(self):
        self.assertTrue(is_newer_version('v4.1.0', '4.0.0'))
        self.assertTrue(is_newer_version('4.0.1', '4.0.0'))
        self.assertTrue(is_newer_version('4.1.0', '4.1.0-rc1'))
        self.assertFalse(is_newer_version('v4.0.0', '4.0.0'))
        self.assertFalse(is_newer_version('3.9.9', '4.0.0'))
        self.assertGreater(parse_semver('v4.2.0'), parse_semver('4.1.9'))

    def test_check_github_release_update_available_and_prompt_dismissal(self):
        payload = {
            'tag_name': 'v4.2.0',
            'name': 'GRC Nexus v4.2.0',
            'body': 'Added two-layer workspace & audit enhancements.',
            'html_url': 'https://github.com/SujalAdhikari-Hacker/GRC-Nexus/releases/tag/v4.2.0',
            'published_at': '2026-12-01T10:00:00Z',
        }
        with patch('core.updates.urlopen', return_value=_FakeHTTPResponse(payload)):
            res = check_github_release(force=True)
        self.assertEqual(res['status'], 'update_available')
        self.assertEqual(res['latest_version'], '4.2.0')
        self.assertTrue(res['update_available'])

        # Org Admin sees automatic prompt banner on Dashboard; Superadmin is blocked from updates
        self.client.force_login(self.superadmin)
        self.assertEqual(self.client.get(reverse('core:system_updates')).status_code, 403)

        self.client.force_login(self.org_admin)
        plat = self.client.get(reverse('core:dashboard'))
        self.assertEqual(plat.status_code, 200)
        self.assertContains(plat, 'id="updatePromptBanner"')
        self.assertContains(plat, 'v4.2.0')

        # Dismiss v4.2.0 -> banner disappears
        dismiss_resp = self.client.post(
            reverse('core:system_updates_dismiss'),
            {'version': '4.2.0', 'next': reverse('core:dashboard')},
        )
        self.assertRedirects(dismiss_resp, reverse('core:dashboard'), fetch_redirect_response=False)
        plat_after = self.client.get(reverse('core:dashboard'))
        self.assertNotContains(plat_after, 'id="updatePromptBanner"')

        # When v4.3.0 is released on GitHub, Org Admin is automatically prompted again!
        payload_next = {**payload, 'tag_name': 'v4.3.0', 'name': 'GRC Nexus v4.3.0'}
        with patch('core.updates.urlopen', return_value=_FakeHTTPResponse(payload_next)):
            check_github_release(force=True)
        plat_next = self.client.get(reverse('core:dashboard'))
        self.assertContains(plat_next, 'id="updatePromptBanner"')
        self.assertContains(plat_next, 'v4.3.0')

    def test_check_github_release_up_to_date_404_and_network_error(self):
        up_to_date = {'tag_name': 'v4.1.0', 'name': 'v4.1.0', 'body': ''}
        with patch('core.updates.urlopen', return_value=_FakeHTTPResponse(up_to_date)):
            res = check_github_release(force=True)
        self.assertEqual(res['status'], 'up_to_date')
        self.assertFalse(res['update_available'])

        # 404 on /releases/latest + empty /tags -> no_releases
        err_404 = HTTPError('https://api.github.com', 404, 'Not Found', {}, io.BytesIO(b''))
        with patch('core.updates.urlopen', side_effect=[err_404, _FakeHTTPResponse([])]):
            res_empty = check_github_release(force=True)
        self.assertEqual(res_empty['status'], 'no_releases')

        # Network error is handled gracefully
        with patch('core.updates.urlopen', side_effect=URLError('timed out')):
            res_err = check_github_release(force=True)
        self.assertEqual(res_err['status'], 'error')
        self.assertIn('Unable to reach GitHub', res_err['error'])

    def test_non_superadmin_forbidden_from_update_endpoints(self):
        self.client.force_login(self.lead)
        self.assertEqual(self.client.get(reverse('core:system_updates')).status_code, 403)
        self.assertEqual(self.client.post(reverse('core:system_updates_check')).status_code, 403)
        self.assertEqual(
            self.client.post(reverse('core:system_updates_dismiss'), {'version': '4.1.0'}).status_code,
            403,
        )

    def test_manual_check_button_clears_dismissal_and_shows_message(self):
        self.client.force_login(self.org_admin)
        pref = UserPreference.get_for(self.org_admin)
        pref.dismissed_update_version = '4.2.0'
        pref.save()

        payload = {'tag_name': 'v4.2.0', 'name': 'GRC Nexus v4.2.0', 'body': 'Fix'}
        with patch('core.updates.urlopen', return_value=_FakeHTTPResponse(payload)):
            resp = self.client.post(reverse('core:system_updates_check'), follow=True)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Update available: GRC Nexus v4.2.0')
        pref.refresh_from_db()
        self.assertEqual(pref.dismissed_update_version, '')


class TwoLayerWorkspaceFlowTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.pw = 'StrongPass!9876'
        cls.superadmin = User.objects.create_superuser('tl_super', 'tls@example.com', cls.pw)
        cls.lead = User.objects.create_user(
            'tl_lead', 'tll@example.com', cls.pw,
            role=User.ROLE_LEAD_AUDITOR, is_hod=True,
        )
        cls.assistant = User.objects.create_user(
            'tl_asst', 'tla@example.com', cls.pw,
            role=User.ROLE_AUDIT_ASSISTANT,
        )
        cls.org_a = Organization.objects.create(
            name='TwoLayer Alpha Corp', industry='FinTech', created_by_auditor=cls.lead,
        )
        cls.dept_a = cls.org_a.get_default_department()
        cls.officer = User.objects.create_user(
            'tl_officer', 'tlo@example.com', cls.pw,
            role=User.ROLE_COMPLIANCE_OFFICER, department=cls.dept_a,
        )
        OrganizationMember.objects.create(user=cls.lead, organization=cls.org_a, role_in_org=User.ROLE_LEAD_AUDITOR)
        OrganizationMember.objects.create(user=cls.assistant, organization=cls.org_a, role_in_org=User.ROLE_AUDIT_ASSISTANT)
        OrganizationMember.objects.create(user=cls.officer, organization=cls.org_a, role_in_org=User.ROLE_COMPLIANCE_OFFICER)

    def test_auditor_must_select_organization_before_entering_grc_workspace(self):
        # Login starts cleanly in Layer 1 (Organization Hub) with no active org
        login_resp = self.client.post(reverse('login'), {'username': 'tl_lead', 'password': self.pw})
        self.assertRedirects(login_resp, reverse('core:portfolio'), fetch_redirect_response=False)
        self.assertIsNone(self.client.session.get('active_organization_id'))

        # Layer 1 Hub hides all GRC module links from the sidebar
        port = self.client.get(reverse('core:portfolio'))
        self.assertEqual(port.status_code, 200)
        self.assertContains(port, 'Workspace Hub')
        self.assertNotContains(port, 'Inventory &amp; Governance')
        self.assertNotContains(port, 'id="companySwitcherBtn"')

        # Trying to visit GRC pages directly before picking an org redirects to /portfolio/
        for url in (reverse('core:dashboard'), reverse('assets:list'), reverse('risks:list'), reverse('audits:list')):
            gate_resp = self.client.get(url)
            self.assertRedirects(gate_resp, reverse('core:portfolio'), fetch_redirect_response=False)

        # Superadmin is strictly blocked from GRC pages (403) and `/` redirects to /platform/
        self.client.force_login(self.superadmin)
        self.assertEqual(self.client.get(reverse('assets:list')).status_code, 403)
        self.assertRedirects(
            self.client.get(reverse('core:dashboard')),
            reverse('core:platform_dashboard'),
            fetch_redirect_response=False,
        )

        # Selecting an organization opens Layer 2 (Clean Client Organization GRC Workspace)
        self.client.force_login(self.lead)
        switch = self.client.post(reverse('core:org_switch'), {'organization_id': self.org_a.pk})
        self.assertRedirects(switch, reverse('core:dashboard'), fetch_redirect_response=False)

        dash = self.client.get(reverse('core:dashboard'))
        self.assertEqual(dash.status_code, 200)
        self.assertContains(dash, 'TwoLayer Alpha Corp')
        self.assertContains(dash, 'All Organizations')
        self.assertContains(dash, 'Inventory &amp; Governance')
        self.assertContains(dash, 'id="companySwitcherBtn"')
        self.assertNotContains(dash, 'Global Audit Logs')

        # Exiting returns cleanly to Layer 1 Hub and locks GRC routes again
        exit_resp = self.client.post(reverse('core:org_exit'))
        self.assertRedirects(exit_resp, reverse('core:portfolio'), fetch_redirect_response=False)
        self.assertIsNone(self.client.session.get('active_organization_id'))
        self.assertRedirects(
            self.client.get(reverse('assets:list')),
            reverse('core:portfolio'),
            fetch_redirect_response=False,
        )

    def test_compliance_officer_bypasses_layer1_and_cannot_exit(self):
        login_resp = self.client.post(reverse('login'), {'username': 'tl_officer', 'password': self.pw})
        self.assertRedirects(login_resp, reverse('core:dashboard'), fetch_redirect_response=False)

        dash = self.client.get(reverse('core:dashboard'))
        self.assertEqual(dash.status_code, 200)
        self.assertContains(dash, 'Compliance Portal')
        self.assertNotContains(dash, 'All Organizations')
        self.assertEqual(self.client.post(reverse('core:org_exit')).status_code, 403)

    def test_org_profile_get_handles_multiple_tenants_and_roles_ui_clean(self):
        from core.models import OrganisationProfile

        # Singleton profile pk=1 exists alongside multiple client org profiles without PK collision
        singleton = OrganisationProfile.get()
        self.assertEqual(singleton.pk, 1)
        org_b = Organization.objects.create(name='TwoLayer Beta Ltd.', industry='Cloud', created_by_auditor=self.lead)
        p_a = OrganisationProfile.get(organization=self.org_a)
        p_b = OrganisationProfile.get(organization=org_b)
        self.assertNotEqual(p_a.pk, p_b.pk)

        org_admin_a = User.objects.create_user(
            'tl_org_admin', 'tloa@example.com', self.pw,
            role=User.ROLE_ORG_ADMIN, department=self.dept_a, is_hod=True,
        )
        OrganizationMember.objects.create(user=org_admin_a, organization=self.org_a, role_in_org=User.ROLE_ORG_ADMIN)
        self.client.force_login(org_admin_a)
        roles_resp = self.client.get(reverse('core:roles_permissions'))
        self.assertEqual(roles_resp.status_code, 200)
        self.assertContains(roles_resp, '5-Tier Multi-Tenant RBAC')
        self.assertContains(roles_resp, 'LEAD_AUDITOR')
        self.assertContains(roles_resp, 'ORG_ADMIN')

        users_resp = self.client.get(reverse('core:users_list'), {'role': 'LEAD_AUDITOR'})
        self.assertEqual(users_resp.status_code, 200)
        self.assertContains(users_resp, 'tl_lead')
        self.assertNotContains(users_resp, 'tl_officer')
