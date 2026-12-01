"""Tests for Multi-Scanner ingestion (Nmap, OpenVAS, Nessus, OWASP ZAP) and automated GRC cascades."""
import json
from datetime import date

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from assets.models import Asset
from controls.models import Control
from core.models import Department, Organization, OrganizationMember, User
from core.tenancy import reset_current_organization, set_current_organization
from frameworks.models import (
    ComplianceAssessment,
    ComplianceAssessmentItem,
    Framework,
    FrameworkControl,
)
from risks.models import Risk
from tickets.models import Ticket
from vulnerabilities.models import Finding, ScanImport, Vulnerability
from vulnerabilities.scanner_import import import_scanner_upload

_NMAP_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -O --script vuln -oX scan.xml">
  <host>
    <status state="up"/>
    <address addr="10.50.1.10" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac"/>
    <hostnames><hostname name="web-prod-01.clienta.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.24.0"/>
        <script id="http-vuln-cve2021-41773" output="VULNERABLE: Path traversal CVE-2021-41773 CVSS: 9.8"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="open"/>
        <service name="telnet" product="Linux telnetd"/>
      </port>
    </ports>
    <os><osmatch name="Ubuntu 22.04 LTS Linux 5.15" accuracy="98"/></os>
  </host>
  <host>
    <status state="up"/>
    <address addr="10.50.1.20" addrtype="ipv4"/>
    <hostnames><hostname name="core-fw-01.clienta.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9"/></port>
    </ports>
    <os><osmatch name="Cisco IOS XE 17.6" accuracy="95"/></os>
  </host>
  <host>
    <status state="down"/>
    <address addr="10.50.1.99" addrtype="ipv4"/>
  </host>
</nmaprun>"""

_OPENVAS_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<report id="rep-1">
  <host>
    <ip>10.50.2.30</ip>
    <detail><name>best_os_txt</name><value>Microsoft Windows Server 2022</value></detail>
    <detail><name>hostname</name><value>db-win-01.clienta.local</value></detail>
  </host>
  <results>
    <result id="res-1">
      <name>OpenSSL Remote Code Execution</name>
      <host>10.50.2.30</host>
      <port>443/tcp</port>
      <threat>Critical</threat>
      <severity>9.8</severity>
      <description>Out-of-bounds buffer write in TLS handshake.</description>
      <nvt oid="1.3.6.1.4.1.25623.1.0.999001">
        <name>OpenSSL Remote Code Execution</name>
        <cvss_base>9.8</cvss_base>
        <refs><ref type="cve" id="CVE-2024-8888"/></refs>
        <tags>summary=Buffer overflow in OpenSSL|solution=Apply vendor OpenSSL security update.</tags>
      </nvt>
    </result>
    <result id="res-log">
      <name>Traceroute Information</name>
      <host>10.50.2.30</host>
      <port>general/tcp</port>
      <threat>Log</threat>
      <severity>0.0</severity>
      <description>Informational hop trace</description>
    </result>
  </results>
</report>"""

_NESSUS_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<NessusClientData_v2>
  <Report name="ClientA Monthly Scan">
    <ReportHost name="app-srv-01.clienta.local">
      <HostProperties>
        <tag name="host-ip">10.50.3.40</tag>
        <tag name="host-fqdn">app-srv-01.clienta.local</tag>
        <tag name="netbios-name">APPSRV01</tag>
        <tag name="operating-system">Red Hat Enterprise Linux 9.2</tag>
        <tag name="mac-address">aa:bb:cc:dd:ee:01</tag>
      </HostProperties>
      <ReportItem port="8443" svc_name="www" protocol="tcp" severity="4" pluginID="1001" pluginName="TLS Certificate Expired or Weak Cipher">
        <risk_factor>Critical</risk_factor>
        <cvss3_base_score>9.1</cvss3_base_score>
        <cve>CVE-2024-7777</cve>
        <cwe>295</cwe>
        <synopsis>Weak TLS configuration detected.</synopsis>
        <description>The remote TLS endpoint supports weak ciphers and an expired certificate.</description>
        <solution>Renew X.509 certificate and disable weak TLS ciphers.</solution>
        <plugin_output>Cipher TLS_RSA_WITH_3DES_EDE_CBC_SHA accepted.</plugin_output>
      </ReportItem>
      <ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information">
        <risk_factor>None</risk_factor>
        <synopsis>Scan metadata only.</synopsis>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>"""

_ZAP_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<OWASPZAPReport version="2.15.0">
  <site name="https://portal.clienta.local:8443" host="portal.clienta.local" port="8443" ssl="true">
    <alerts>
      <alertitem>
        <pluginid>40018</pluginid>
        <alert>SQL Injection</alert>
        <riskcode>3</riskcode>
        <riskdesc>High (High)</riskdesc>
        <cweid>89</cweid>
        <desc>&lt;p&gt;Unsanitized SQL query parameter.&lt;/p&gt;</desc>
        <solution>&lt;p&gt;Use parameterized prepared statements.&lt;/p&gt;</solution>
        <instances>
          <instance>
            <uri>https://portal.clienta.local:8443/api/search</uri>
            <method>POST</method>
          </instance>
        </instances>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>"""


class MultiScannerIngestionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org_a = Organization.objects.create(name='Client Alpha Corp', industry='FinTech')
        cls.org_b = Organization.objects.create(name='Client Beta Health', industry='Healthcare')

        cls.dept_a = Department.objects.create(name='SecOps', organization=cls.org_a)
        cls.dept_b = Department.objects.create(name='MedIT', organization=cls.org_b)

        cls.auditor = User.objects.create_user(
            username='lead_scan_auditor',
            password='StrongPassword!123',
            role=User.ROLE_LEAD_AUDITOR,
            department=cls.dept_a,
            is_hod=True,
        )
        OrganizationMember.objects.create(
            user=cls.auditor, organization=cls.org_a, role_in_org=User.ROLE_LEAD_AUDITOR
        )

        cls.compliance_officer = User.objects.create_user(
            username='alpha_co',
            password='StrongPassword!123',
            role=User.ROLE_COMPLIANCE_OFFICER,
            department=cls.dept_a,
            is_hod=True,
        )
        OrganizationMember.objects.create(
            user=cls.compliance_officer, organization=cls.org_a, role_in_org=User.ROLE_COMPLIANCE_OFFICER
        )

        cls.fw = Framework.objects.create(name='Scan Test ISO 27001', version='2022')
        cls.fc_vuln = FrameworkControl.objects.create(
            framework=cls.fw,
            code='A.8.8',
            title='Management of technical vulnerabilities',
            description='Technical vulnerabilities of information systems shall be obtained and evaluated.',
        )
        cls.fc_web = FrameworkControl.objects.create(
            framework=cls.fw,
            code='A.8.28',
            title='Secure coding and web application security testing',
            description='Secure coding principles and injection prevention shall be applied.',
        )
        cls.fc_tls = FrameworkControl.objects.create(
            framework=cls.fw,
            code='A.8.24',
            title='Use of cryptography and TLS cipher standards',
            description='Rules for effective cryptography and TLS certificates shall be enforced.',
        )
        cls.fc_net = FrameworkControl.objects.create(
            framework=cls.fw,
            code='A.8.20',
            title='Network security and port filtering',
            description='Networks and network services shall be secured and unnecessary ports filtered.',
        )
        cls.fc_inv = FrameworkControl.objects.create(
            framework=cls.fw,
            code='A.5.9',
            title='Inventory of information and other associated assets',
            description='An active asset inventory of devices and software shall be maintained.',
        )
        cls.org_a.assigned_frameworks.add(cls.fw)
        cls.org_b.assigned_frameworks.add(cls.fw)

        cls.assessment_a = ComplianceAssessment.objects.create(
            framework=cls.fw,
            name='Alpha Readiness Q4',
            status='in_progress',
            owner_dept=cls.dept_a,
            organization=cls.org_a,
            assessment_date=date(2026, 12, 1),
        )
        for fc, st in (
            (cls.fc_vuln, 'compliant'),
            (cls.fc_web, 'compliant'),
            (cls.fc_tls, 'not_assessed'),
            (cls.fc_net, 'compliant'),
            (cls.fc_inv, 'not_assessed'),
        ):
            ComplianceAssessmentItem.objects.create(
                assessment=cls.assessment_a,
                framework_control=fc,
                status=st,
            )

        cls.assessment_b = ComplianceAssessment.objects.create(
            framework=cls.fw,
            name='Beta Readiness Q4',
            status='in_progress',
            owner_dept=cls.dept_b,
            organization=cls.org_b,
            assessment_date=date(2026, 12, 1),
        )
        ComplianceAssessmentItem.objects.create(
            assessment=cls.assessment_b,
            framework_control=cls.fc_vuln,
            status='compliant',
        )

        cls.control_vuln = Control.objects.create(
            name='Enterprise Patch & Vulnerability Management',
            code='CTL-VULN-01',
            category='technical',
            status='implemented',
            effectiveness_rating='effective',
            last_tested=date(2026, 11, 1),
            owner_dept=cls.dept_a,
            organization=cls.org_a,
        )
        cls.control_vuln.framework_controls.add(cls.fc_vuln, cls.fc_tls)

    def _run_org_a_upload(self, filename, content, *, tickets=False, user=None):
        token = set_current_organization(self.org_a)
        try:
            upload = SimpleUploadedFile(filename, content)
            return import_scanner_upload(
                upload,
                user or self.auditor,
                organization=self.org_a,
                owner_dept=self.dept_a,
                auto_create_assets=True,
                auto_create_risks=True,
                auto_update_compliance=True,
                auto_create_tickets=tickets,
            )
        finally:
            reset_current_organization(token)

    def test_nmap_xml_discovers_assets_findings_risks_and_compliance_idempotently(self):
        res1 = self._run_org_a_upload('nmap_corp.xml', _NMAP_XML)

        self.assertEqual(res1['scanner'], 'Nmap')
        self.assertEqual(res1['hosts_discovered'], 2)  # down host ignored
        self.assertEqual(res1['assets_created'], 2)
        self.assertEqual(res1['created'], 2)  # CVE script + telnet risky port
        self.assertGreaterEqual(res1['risks_created'], 2)
        self.assertGreaterEqual(res1['compliance_items_updated'], 2)

        web = Asset.objects.get(organization=self.org_a, ip_address='10.50.1.10')
        self.assertEqual(web.os_family, 'linux')
        self.assertEqual(web.asset_type, 'hardware')
        self.assertEqual(web.fqdn, 'web-prod-01.clienta.local')
        self.assertIn('443/tcp', web.description)

        fw = Asset.objects.get(organization=self.org_a, ip_address='10.50.1.20')
        self.assertEqual(fw.os_family, 'network')
        self.assertEqual(fw.asset_type, 'network')

        # Compliance updated on Org A ONLY, Org B untouched
        item_vuln = ComplianceAssessmentItem.objects.get(assessment=self.assessment_a, framework_control=self.fc_vuln)
        item_net = ComplianceAssessmentItem.objects.get(assessment=self.assessment_a, framework_control=self.fc_net)
        item_b = ComplianceAssessmentItem.objects.get(assessment=self.assessment_b, framework_control=self.fc_vuln)
        self.assertEqual(item_vuln.status, 'non_compliant')
        self.assertEqual(item_net.status, 'non_compliant')
        self.assertIn('[Auto-Scan', item_vuln.notes)
        self.assertEqual(item_b.status, 'compliant')

        # Control downgraded from effective -> partially_effective
        self.control_vuln.refresh_from_db()
        self.assertEqual(self.control_vuln.effectiveness_rating, 'partially_effective')

        # Re-importing the exact same Nmap scan does not duplicate assets or findings
        res2 = self._run_org_a_upload('nmap_corp.xml', _NMAP_XML)
        self.assertEqual(res2['assets_created'], 0)
        self.assertEqual(res2['created'], 0)
        self.assertEqual(res2['updated'], 2)
        self.assertEqual(Asset.objects.filter(organization=self.org_a, ip_address='10.50.1.10').count(), 1)

    def test_openvas_xml_registers_host_skips_log_and_creates_risk(self):
        res = self._run_org_a_upload('openvas_report.xml', _OPENVAS_XML)

        self.assertEqual(res['scanner'], 'OpenVAS')
        self.assertEqual(res['hosts_discovered'], 1)
        self.assertEqual(res['assets_created'], 1)
        self.assertEqual(res['created'], 1)  # Log entry skipped
        self.assertEqual(res['risks_created'], 1)

        db_asset = Asset.objects.get(organization=self.org_a, ip_address='10.50.2.30')
        self.assertEqual(db_asset.os_family, 'windows')
        finding = Finding.objects.get(asset=db_asset, vulnerability__cve_id='CVE-2024-8888')
        self.assertEqual(finding.solution, 'Apply vendor OpenSSL security update.')
        self.assertTrue(Risk.objects.filter(source_finding=finding, organization=self.org_a).exists())

    def test_nessus_file_creates_asset_finding_risk_compliance_and_ticket(self):
        res = self._run_org_a_upload('scan.nessus', _NESSUS_XML, tickets=True)

        self.assertEqual(res['scanner'], 'Nessus')
        self.assertEqual(res['assets_created'], 1)
        self.assertEqual(res['created'], 1)  # severity 0 plugin ignored
        self.assertEqual(res['risks_created'], 1)
        self.assertEqual(res['tickets_created'], 1)

        asset = Asset.objects.get(organization=self.org_a, ip_address='10.50.3.40')
        self.assertEqual(asset.os_family, 'linux')
        self.assertEqual(asset.hostname, 'APPSRV01')

        tls_item = ComplianceAssessmentItem.objects.get(assessment=self.assessment_a, framework_control=self.fc_tls)
        self.assertEqual(tls_item.status, 'non_compliant')
        self.assertEqual(Ticket.objects.filter(organization=self.org_a, source='vulnerability').count(), 1)

    def test_owasp_zap_json_and_xml_create_software_asset_and_flag_web_compliance(self):
        zap_json = json.dumps({
            'site': [{
                '@name': 'https://shop.clienta.local',
                '@host': 'shop.clienta.local',
                '@port': '443',
                '@ssl': 'true',
                'alerts': [{
                    'pluginid': '40018',
                    'alert': 'SQL Injection',
                    'riskcode': '3',
                    'riskdesc': 'High (High)',
                    'cweid': '89',
                    'desc': '<p>SQL injection via <b>id</b> parameter.</p>',
                    'solution': '<p>Use bound parameters.</p>',
                    'instances': [{'uri': 'https://shop.clienta.local/items?id=1', 'method': 'GET'}],
                }],
            }]
        }).encode('utf-8')

        res_json = self._run_org_a_upload('zap_report.json', zap_json)
        self.assertEqual(res_json['scanner'], 'OWASP ZAP')
        self.assertEqual(res_json['assets_created'], 1)
        self.assertEqual(res_json['created'], 1)
        self.assertEqual(res_json['risks_created'], 1)

        app = Asset.objects.get(organization=self.org_a, fqdn='shop.clienta.local')
        self.assertEqual(app.asset_type, 'software')
        finding = Finding.objects.get(asset=app)
        self.assertEqual(finding.vulnerability.cvss_severity, 'critical')
        self.assertNotIn('<p>', finding.solution)

        web_item = ComplianceAssessmentItem.objects.get(assessment=self.assessment_a, framework_control=self.fc_web)
        self.assertEqual(web_item.status, 'non_compliant')

        # XML ZAP report works identically
        res_xml = self._run_org_a_upload('zap_report.xml', _ZAP_XML)
        self.assertEqual(res_xml['scanner'], 'OWASP ZAP')
        self.assertEqual(res_xml['assets_created'], 1)
        self.assertEqual(res_xml['created'], 1)
        self.assertTrue(Asset.objects.filter(organization=self.org_a, fqdn='portal.clienta.local', asset_type='software').exists())

    def test_compliance_auto_initializes_assessment_for_org_without_one(self):
        org_c = Organization.objects.create(name='Client Gamma Startup')
        dept_c = Department.objects.create(name='IT', organization=org_c)
        org_c.assigned_frameworks.add(self.fw)
        auditor_c = User.objects.create_user(
            username='gamma_auditor',
            password='StrongPassword!123',
            role=User.ROLE_LEAD_AUDITOR,
            department=dept_c,
        )
        OrganizationMember.objects.create(
            user=auditor_c, organization=org_c, role_in_org=User.ROLE_LEAD_AUDITOR
        )

        token = set_current_organization(org_c)
        try:
            res = import_scanner_upload(
                SimpleUploadedFile('nmap.xml', _NMAP_XML),
                auditor_c,
                organization=org_c,
                owner_dept=dept_c,
                auto_create_assets=True,
                auto_create_risks=True,
                auto_update_compliance=True,
            )
        finally:
            reset_current_organization(token)

        self.assertEqual(res['assessments_created'], 1)
        self.assertGreaterEqual(res['compliance_items_updated'], 2)
        auto_assess = ComplianceAssessment.objects.get(organization=org_c, framework=self.fw)
        self.assertEqual(auto_assess.status, 'in_progress')
        self.assertTrue(auto_assess.items.filter(status='non_compliant').exists())

    def test_xxe_dtd_and_compliance_officer_write_protection(self):
        xxe_payload = b"""<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>"""
        res_xxe = self._run_org_a_upload('evil.xml', xxe_payload)
        self.assertIn('error', res_xxe)
        self.assertIn('blocked for security', res_xxe['error'])

        # Compliance Officer locked to Org A must NOT mutate ComplianceAssessmentItems
        res_co = self._run_org_a_upload('openvas.xml', _OPENVAS_XML, user=self.compliance_officer)
        self.assertEqual(res_co['created'], 1)
        self.assertEqual(res_co['compliance_items_updated'], 0)

    def test_http_post_view_persists_scan_import_history_and_renders_summary(self):
        self.client.force_login(self.auditor)
        session = self.client.session
        session['active_organization_id'] = self.org_a.pk
        session.save()

        url = reverse('vulnerabilities:scanner_import')
        resp = self.client.post(
            url,
            {
                'file': SimpleUploadedFile('nessus.nessus', _NESSUS_XML),
                'owner_dept': self.dept_a.pk,
                'auto_create_assets': 'on',
                'auto_create_risks': 'on',
                'auto_update_compliance': 'on',
                'auto_create_tickets': 'on',
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Ingestion &amp; Cascade Summary')
        self.assertTrue(ScanImport.objects.filter(organization=self.org_a, scanner_type='Nessus').exists())
        self.assertTrue(Finding.objects.filter(organization=self.org_a).exists())
