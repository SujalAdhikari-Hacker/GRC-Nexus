"""Excel round-trip tests: export, create, update, partial rows, scoping."""
from io import BytesIO

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse
from openpyxl import Workbook, load_workbook

from assets.models import Asset, AssetCategory
from core.models import Department, User
from incidents.models import Incident
from risks.models import Risk, RiskCategory, RiskTreatment
from tickets.models import Ticket
from vulnerabilities.models import Finding, Vulnerability

HEADERS = ['ID', 'Title', 'Category', 'Department', 'Likelihood (1-5)', 'Impact (1-5)']


def workbook(headers, rows):
    book = Workbook()
    sheet = book.active
    sheet.title = 'Data'
    sheet.append(headers)
    for row in rows:
        sheet.append(row)
    output = BytesIO()
    book.save(output)
    return output.getvalue()


def uploaded(content, name='data.xlsx'):
    return SimpleUploadedFile(
        name, content,
        content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    )


class DataExchangeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.dept = Department.objects.create(name='IT')
        cls.other_dept = Department.objects.create(name='Finance')
        cls.user = User.objects.create_user(
            'importer', 'importer@example.com', 'pw',
            department=cls.dept, is_hod=True,
        )
        cls.category = RiskCategory.objects.create(name='Cyber')
        cls.risk = Risk.objects.create(
            title='Phishing risk', category=cls.category,
            owner_dept=cls.dept, likelihood=3, impact=4,
        )

    def post_rows(self, rows, headers=HEADERS):
        self.client.force_login(self.user)
        return self.client.post(reverse('core:data_exchange'), {
            'entity': 'risks',
            'file': uploaded(workbook(headers, rows)),
        })

    def post_file(self, entity, content, name='data.xlsx'):
        self.client.force_login(self.user)
        return self.client.post(reverse('core:data_exchange'), {
            'entity': entity,
            'file': uploaded(content, name),
        })

    def test_signing_in_is_required(self):
        response = self.client.get(reverse('core:data_exchange'))
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login/', response['Location'])

    def test_export_contains_the_rows_the_user_may_see(self):
        Risk.objects.create(
            title='Finance only', category=self.category,
            owner_dept=self.other_dept, likelihood=2, impact=2,
        )
        self.client.force_login(self.user)

        response = self.client.get(
            reverse('core:data_export', args=['risks'])
        )

        self.assertEqual(response.status_code, 200)
        book = load_workbook(BytesIO(response.content))
        sheet = book['Data']
        self.assertEqual(sheet.cell(row=1, column=1).value, 'ID')
        titles = [row[1] for row in sheet.iter_rows(min_row=2, values_only=True)]
        self.assertIn('Phishing risk', titles)
        self.assertNotIn('Finance only', titles)

    def test_a_blank_id_creates_a_risk(self):
        response = self.post_rows(
            [['', 'New supplier risk', 'Cyber', 'IT', 2, 5]]
        )

        self.assertEqual(response.context['result']['created'], 1)
        risk = Risk.objects.get(title='New supplier risk')
        self.assertEqual(risk.owner_dept, self.dept)
        self.assertEqual(risk.inherent_score, 10)

    def test_an_id_updates_the_row(self):
        response = self.post_rows(
            [[self.risk.pk, 'Phishing risk (revised)', '', '', '', '']]
        )

        self.assertEqual(response.context['result']['updated'], 1)
        self.risk.refresh_from_db()
        self.assertEqual(self.risk.title, 'Phishing risk (revised)')

    def test_a_blank_cell_leaves_the_stored_value_alone(self):
        self.post_rows([[self.risk.pk, 'Renamed', '', '', '', '']])

        self.risk.refresh_from_db()
        self.assertEqual(self.risk.impact, 4)
        self.assertEqual(self.risk.category, self.category)

    def test_a_bad_row_is_reported_and_the_good_row_still_imports(self):
        response = self.post_rows([
            ['', 'Good risk', 'Cyber', 'IT', 3, 3],
            ['', 'Bad risk', 'No Such Category', 'IT', 3, 3],
        ])

        result = response.context['result']
        self.assertEqual(result['created'], 1)
        self.assertEqual(len(result['errors']), 1)
        row_number, message = result['errors'][0]
        self.assertEqual(row_number, 3)
        self.assertIn('No Such Category', message)
        self.assertTrue(Risk.objects.filter(title='Good risk').exists())

    def test_a_user_cannot_update_another_departments_row(self):
        finance_risk = Risk.objects.create(
            title='Finance risk', category=self.category,
            owner_dept=self.other_dept, likelihood=2, impact=2,
        )

        response = self.post_rows([[finance_risk.pk, 'Hijacked', '', '', '', '']])

        self.assertEqual(response.context['result']['updated'], 0)
        finance_risk.refresh_from_db()
        self.assertEqual(finance_risk.title, 'Finance risk')

    def test_formula_like_text_round_trips_without_the_export_escape(self):
        formula_risk = Risk.objects.create(
            title='=SUM(A1)', category=self.category,
            owner_dept=self.dept, likelihood=2, impact=2,
        )
        self.client.force_login(self.user)
        export = self.client.get(reverse('core:data_export', args=['risks']))

        response = self.client.post(reverse('core:data_exchange'), {
            'entity': 'risks',
            'file': uploaded(export.content),
        })

        self.assertEqual(response.context['result']['errors'], [])
        formula_risk.refresh_from_db()
        self.assertEqual(formula_risk.title, '=SUM(A1)')

    def test_the_template_has_headers_but_no_rows(self):
        self.client.force_login(self.user)

        response = self.client.get(
            reverse('core:data_export', args=['risks']) + '?template=1'
        )

        sheet = load_workbook(BytesIO(response.content))['Data']
        self.assertEqual(sheet.max_row, 1)
        self.assertEqual(sheet.cell(row=1, column=1).value, 'ID')
        self.assertEqual(sheet.cell(row=1, column=2).value, 'Title')

    def test_csv_export_can_be_uploaded_back(self):
        self.client.force_login(self.user)
        export = self.client.get(
            reverse('core:data_export', args=['risks']) + '?format=csv'
        )
        self.assertIn('ID,Title', export.content.decode('utf-8-sig'))

        response = self.post_file('risks', export.content, 'risks.csv')

        result = response.context['result']
        self.assertEqual(result['updated'], 1)
        self.assertEqual(result['errors'], [])

    def test_csv_upload_creates_a_risk(self):
        content = (
            'ID,Title,Category,Department,Likelihood (1-5),Impact (1-5)\n'
            ',CSV risk,Cyber,IT,4,5\n'
        ).encode('utf-8')

        response = self.post_file('risks', content, 'risks.csv')

        self.assertEqual(response.context['result']['created'], 1)
        self.assertTrue(Risk.objects.filter(title='CSV risk').exists())

    def test_asset_upload_creates_an_asset(self):
        AssetCategory.objects.create(name='Server')
        headers = [
            'ID', 'Name', 'Description', 'Type', 'Department',
            'Asset Category', 'Criticality (1-4)',
        ]

        response = self.post_file('assets', workbook(headers, [
            ['', 'Payments API', 'Public payments API server', 'software', 'IT', 'Server', 3],
        ]), 'assets.xlsx')

        self.assertEqual(response.context['result']['created'], 1)
        asset = Asset.objects.get(name='Payments API')
        self.assertEqual(asset.owner_dept, self.dept)
        self.assertEqual(asset.criticality, 3)

    def test_asset_upload_carries_the_continuity_fields(self):
        from policies.models import Policy

        bcp = Policy.objects.create(
            title='Business Continuity Plan', code='BCP-001', owner_dept=self.dept,
        )
        drp = Policy.objects.create(
            title='Disaster Recovery Plan', code='DRP-001', owner_dept=self.dept,
        )
        headers = [
            'ID', 'Name', 'Description', 'Type', 'Department',
            'RTO Hours', 'RPO Hours', 'MTPD Hours',
            'BCP Policy', 'DRP Policy', 'Last Continuity Test',
        ]

        response = self.post_file('assets', workbook(headers, [
            ['', 'Payments API', 'Public payments API server', 'software', 'IT',
             4, 1, 24, 'BCP-001', 'DRP-001', '2026-01-15'],
        ]), 'assets.xlsx')

        self.assertEqual(response.context['result']['created'], 1)
        asset = Asset.objects.get(name='Payments API')
        self.assertEqual(asset.rto_hours, 4)
        self.assertEqual(asset.rpo_hours, 1)
        self.assertEqual(asset.mtpd_hours, 24)
        self.assertEqual(asset.bcp_policy, bcp)
        self.assertEqual(asset.drp_policy, drp)
        self.assertEqual(asset.last_continuity_test.isoformat(), '2026-01-15')
        self.assertEqual(asset.continuity_gaps, [])

    def test_incident_upload_numbers_its_own_reference(self):
        headers = ['ID', 'Title', 'Description', 'Department', 'Detected At']

        response = self.post_file('incidents', workbook(headers, [
            ['', 'Phishing wave', 'Reported by staff', 'IT', '2026-01-02 10:30'],
        ]), 'incidents.xlsx')

        self.assertEqual(response.context['result']['created'], 1)
        incident = Incident.objects.get(title='Phishing wave')
        self.assertTrue(incident.reference.startswith('INC-'))
        self.assertEqual(incident.detected_at.year, 2026)

    def test_pdf_export_returns_a_pdf(self):
        self.client.force_login(self.user)

        response = self.client.get(
            reverse('core:data_export', args=['risks']) + '?format=pdf'
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/pdf')
        self.assertTrue(response.content.startswith(b'%PDF'))

    def test_a_non_hod_user_cannot_use_the_page(self):
        plain = User.objects.create_user(
            'plain', 'plain@example.com', 'pw', department=self.dept,
        )
        self.client.force_login(plain)

        self.assertEqual(
            self.client.get(reverse('core:data_exchange')).status_code, 403
        )
        self.assertEqual(
            self.client.get(reverse('core:data_export', args=['risks'])).status_code,
            403,
        )

    def test_risk_treatment_upload_links_the_named_risk(self):
        headers = ['ID', 'Risk', 'Action Plan', 'Status']

        response = self.post_file('treatments', workbook(headers, [
            ['', 'Phishing risk', 'Run quarterly awareness training', 'planned'],
        ]), 'treatments.xlsx')

        self.assertEqual(response.context['result']['created'], 1)
        treatment = RiskTreatment.objects.get(action_plan='Run quarterly awareness training')
        self.assertEqual(treatment.risk, self.risk)

    def test_treatment_for_another_departments_risk_is_rejected(self):
        other = Risk.objects.create(
            title='Finance risk', category=self.category,
            owner_dept=self.other_dept, likelihood=2, impact=2,
        )
        headers = ['ID', 'Risk', 'Action Plan']

        response = self.post_file('treatments', workbook(headers, [
            ['', other.title, 'Should not import'],
        ]), 'treatments.xlsx')

        result = response.context['result']
        self.assertEqual(result['created'], 0)
        self.assertTrue(result['errors'])
        self.assertFalse(RiskTreatment.objects.exists())

    def test_ticket_upload_numbers_its_own_reference(self):
        headers = ['ID', 'Title', 'Department', 'Priority (1-4)']

        response = self.post_file('tickets', workbook(headers, [
            ['', 'Patch the VPN appliance', 'IT', 1],
        ]), 'tickets.xlsx')

        self.assertEqual(response.context['result']['created'], 1)
        ticket = Ticket.objects.get(title='Patch the VPN appliance')
        self.assertTrue(ticket.ticket_id.startswith('TKT-'))
        self.assertEqual(ticket.owner_dept, self.dept)

    def test_vulnerability_finding_upload_links_asset_and_cve(self):
        asset = Asset.objects.create(
            name='Payments API', description='Public payments API server',
            owner_dept=self.dept,
        )
        vulnerability = Vulnerability.objects.create(
            cve_id='CVE-2026-0001', title='Example vulnerability',
        )
        headers = ['ID', 'CVE ID', 'Asset', 'Discovered Date']

        response = self.post_file('vulnerability-findings', workbook(headers, [
            ['', 'CVE-2026-0001', asset.name, '2026-02-03'],
        ]), 'findings.xlsx')

        self.assertEqual(response.context['result']['created'], 1)
        finding = Finding.objects.get(vulnerability=vulnerability)
        self.assertEqual(finding.asset, asset)
        self.assertEqual(finding.owner_dept, self.dept)
        self.assertIsNotNone(finding.sla_due_date)

    def test_finding_for_another_departments_asset_is_rejected(self):
        asset = Asset.objects.create(
            name='Finance ledger', description='Finance ledger server',
            owner_dept=self.other_dept,
        )
        Vulnerability.objects.create(
            cve_id='CVE-2026-0002', title='Example vulnerability',
        )
        headers = ['ID', 'CVE ID', 'Asset', 'Discovered Date']

        response = self.post_file('vulnerability-findings', workbook(headers, [
            ['', 'CVE-2026-0002', asset.name, '2026-02-03'],
        ]), 'findings.xlsx')

        result = response.context['result']
        self.assertEqual(result['created'], 0)
        self.assertTrue(result['errors'])
        self.assertFalse(Finding.objects.exists())

    def test_data_exchange_ui_shows_only_excel_and_csv_options_and_csv_template_works(self):
        self.client.force_login(self.user)
        page = self.client.get(reverse('core:data_exchange'))
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, '?format=pdf')
        self.assertContains(page, '?format=csv&template=1')
        self.assertContains(page, '?template=1')

        csv_tpl = self.client.get(reverse('core:data_export', args=['risks']) + '?format=csv&template=1')
        self.assertEqual(csv_tpl.status_code, 200)
        lines = csv_tpl.content.decode('utf-8-sig').strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn('ID,Title', lines[0])

    def test_all_entity_excel_templates_include_strict_dropdowns_and_sync_with_live_db(self):
        from core.excel_io import ENTITIES
        from vendors.models import Vendor

        AssetCategory.objects.create(name='Container')
        Vendor.objects.create(name='Initial Vendor', owner_dept=self.dept)
        self.client.force_login(self.user)

        def _options_for_column(book, col_letter):
            data_sheet = book['Data']
            opt_sheet = book['_Options']
            matched = None
            for dv in data_sheet.data_validations.dataValidation:
                if f'{col_letter}2' in dv.sqref:
                    matched = dv
                    break
            self.assertIsNotNone(matched, f'No DataValidation attached to column {col_letter}')
            self.assertEqual(matched.type, 'list')
            self.assertEqual(matched.errorStyle, 'stop')
            self.assertFalse(bool(matched.showDropDown))
            # Parse =_Options!$C$2:$C$N
            ref_range = matched.formula1.split('!', 1)[1].replace('$', '')
            opt_col = ref_range.split(':')[0][0]
            start_row = int(ref_range.split(':')[0][1:])
            end_row = int(ref_range.split(':')[1][1:])
            return [opt_sheet[f'{opt_col}{r}'].value for r in range(start_row, end_row + 1)]

        # 1. Verify EVERY entity template builds clean _Options + DataValidation rules
        for key in ENTITIES:
            resp = self.client.get(reverse('core:data_export', args=[key]) + '?template=1')
            self.assertEqual(resp.status_code, 200, msg=f'Entity {key} template failed')
            wb = load_workbook(BytesIO(resp.content))
            self.assertIn('_Options', wb.sheetnames, msg=f'Entity {key} missing _Options sheet')
            self.assertEqual(wb['_Options'].sheet_state, 'hidden')
            self.assertGreater(len(wb['Data'].data_validations.dataValidation), 0, msg=f'Entity {key} missing DataValidation')

        # 2. Verify exact numeric & choice dropdowns on Risks (1-5), Assets (1-4 & 1-3), Vendors (1-3 & Yes/No)
        risk_wb = load_workbook(BytesIO(self.client.get(reverse('core:data_export', args=['risks']) + '?template=1').content))
        risk_headers = [c.value for c in risk_wb['Data'][1]]
        from openpyxl.utils import get_column_letter
        self.assertEqual(_options_for_column(risk_wb, get_column_letter(risk_headers.index('Likelihood (1-5)') + 1)), [1, 2, 3, 4, 5])
        self.assertEqual(_options_for_column(risk_wb, get_column_letter(risk_headers.index('Impact (1-5)') + 1)), [1, 2, 3, 4, 5])
        cat_col = get_column_letter(risk_headers.index('Category') + 1)
        self.assertEqual(_options_for_column(risk_wb, cat_col), ['Cyber'])

        asset_wb = load_workbook(BytesIO(self.client.get(reverse('core:data_export', args=['assets']) + '?template=1').content))
        asset_headers = [c.value for c in asset_wb['Data'][1]]
        self.assertEqual(_options_for_column(asset_wb, get_column_letter(asset_headers.index('Criticality (1-4)') + 1)), [1, 2, 3, 4])
        self.assertEqual(_options_for_column(asset_wb, get_column_letter(asset_headers.index('Confidentiality (1-3)') + 1)), [1, 2, 3])
        self.assertEqual(_options_for_column(asset_wb, get_column_letter(asset_headers.index('Is Active') + 1)), ['Yes', 'No'])

        vendor_wb = load_workbook(BytesIO(self.client.get(reverse('core:data_export', args=['vendors']) + '?template=1').content))
        vendor_headers = [c.value for c in vendor_wb['Data'][1]]
        self.assertEqual(_options_for_column(vendor_wb, get_column_letter(vendor_headers.index('Tier (1-3)') + 1)), [1, 2, 3])
        self.assertEqual(_options_for_column(vendor_wb, get_column_letter(vendor_headers.index('Data Sensitivity (0-4)') + 1)), [0, 1, 2, 3, 4])

        # 3. Dynamic DB sync check: adding new DB options updates the downloaded Excel dropdowns automatically
        RiskCategory.objects.create(name='AI Governance')
        Vendor.objects.create(name='Cloudflare', owner_dept=self.dept)
        risk_wb2 = load_workbook(BytesIO(self.client.get(reverse('core:data_export', args=['risks'])).content))
        self.assertEqual(_options_for_column(risk_wb2, cat_col), ['AI Governance', 'Cyber'])
        asset_wb2 = load_workbook(BytesIO(self.client.get(reverse('core:data_export', args=['assets']) + '?template=1').content))
        vendor_col = get_column_letter(asset_headers.index('Vendor') + 1)
        self.assertEqual(_options_for_column(asset_wb2, vendor_col), ['Cloudflare', 'Initial Vendor'])

    def test_upload_strictly_rejects_out_of_range_and_fractional_dropdown_values(self):
        bad_rows = [
            ['', 'Out of range likelihood', 'Cyber', 'IT', 6, 3],
            ['', 'Fractional impact', 'Cyber', 'IT', 3, 2.5],
        ]
        response = self.post_rows(bad_rows)
        result = response.context['result']
        self.assertEqual(result['created'], 0)
        self.assertEqual(len(result['errors']), 2)
        self.assertFalse(Risk.objects.filter(title='Out of range likelihood').exists())
        self.assertFalse(Risk.objects.filter(title='Fractional impact').exists())

    def test_nonexistent_id_gives_clear_blank_id_hint_and_org_scoped_department_resolves_cleanly(self):
        from core.models import Organization, OrganizationMember

        resp_bad_id = self.post_rows([[99999, 'New Asset Attempt', 'Cyber', 'IT', 3, 3]])
        errs = resp_bad_id.context['result']['errors']
        self.assertEqual(len(errs), 1)
        self.assertIn('leave the ID cell BLANK to add a new record', errs[0][1])

        org_a = Organization.objects.create(name='Org Alpha')
        org_b = Organization.objects.create(name='Org Beta')
        dept_a = org_a.get_default_department()
        dept_b = org_b.get_default_department()
        self.assertEqual(dept_a.name, dept_b.name)

        lead = User.objects.create_user(
            'lead_imp', 'lead_imp@example.com', 'pw',
            role=User.ROLE_LEAD_AUDITOR, is_hod=True,
        )
        OrganizationMember.objects.create(user=lead, organization=org_b, role_in_org=User.ROLE_LEAD_AUDITOR)

        self.client.force_login(lead)
        session = self.client.session
        session['active_organization_id'] = org_b.pk
        session.save()

        headers = ['ID', 'Name', 'Type', 'Department', 'Criticality (1-4)', 'Description']
        resp = self.client.post(reverse('core:data_exchange'), {
            'entity': 'assets',
            'file': uploaded(workbook(headers, [[
                '', 'Org Beta Server', 'hardware', dept_b.name, 3,
                'Primary production server inside Org Beta',
            ]])),
        })
        self.assertEqual(resp.context['result']['created'], 1)
        created = Asset.objects.get(name='Org Beta Server')
        self.assertEqual(created.organization_id, org_b.pk)
        self.assertEqual(created.owner_dept_id, dept_b.pk)
