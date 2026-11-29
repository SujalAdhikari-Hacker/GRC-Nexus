"""Seed realistic multi-tenant client organizations, 4-tier RBAC roles, and sample data."""
from datetime import date, timedelta

from django.core.management.base import BaseCommand
from django.db import transaction

from assets.models import Asset
from audits.models import Audit, AuditFinding, EvidenceItem, ReviewComment
from controls.models import Control
from core.models import Department, Organization, OrganizationMember, User
from frameworks.models import Framework
from risks.models import Risk, RiskCategory
from tickets.models import Ticket


class Command(BaseCommand):
    help = 'Seed multi-tenant client organizations, Lead Auditor, Audit Assistant, and Compliance Officers.'

    @transaction.atomic
    def handle(self, *args, **options):
        superadmin = User.objects.filter(is_superuser=True).order_by('id').first()
        if superadmin and superadmin.role != User.ROLE_SUPERADMIN:
            superadmin.role = User.ROLE_SUPERADMIN
            superadmin.save(update_fields=['role'])

        # Users
        lead_auditor, _ = User.objects.get_or_create(
            username='lead_auditor',
            defaults={
                'email': 'lead.auditor@grcnexus.local',
                'first_name': 'Aarav',
                'last_name': 'Karki',
                'role': User.ROLE_LEAD_AUDITOR,
                'account_status': 'active',
                'is_hod': True,
            },
        )
        lead_auditor.set_password('P@ssw0rd1234')
        lead_auditor.role = User.ROLE_LEAD_AUDITOR
        lead_auditor.account_status = 'active'
        lead_auditor.is_hod = True
        lead_auditor.must_change_password = False
        lead_auditor.save()

        audit_assistant, _ = User.objects.get_or_create(
            username='audit_assistant',
            defaults={
                'email': 'assistant@grcnexus.local',
                'first_name': 'Nisha',
                'last_name': 'Shrestha',
                'role': User.ROLE_AUDIT_ASSISTANT,
                'account_status': 'active',
            },
        )
        audit_assistant.set_password('P@ssw0rd1234')
        audit_assistant.role = User.ROLE_AUDIT_ASSISTANT
        audit_assistant.account_status = 'active'
        audit_assistant.must_change_password = False
        audit_assistant.save()

        # Client organizations
        org_fintech, _ = Organization.objects.get_or_create(
            slug='himalayan-fintech-ltd',
            defaults={
                'name': 'Himalayan FinTech Ltd.',
                'industry': 'Digital Payments & FinTech',
                'status': 'active',
                'created_by_auditor': lead_auditor,
                'contact_email': 'compliance@himalayanfintech.local',
            },
        )
        org_health, _ = Organization.objects.get_or_create(
            slug='everest-health-systems',
            defaults={
                'name': 'Everest Health Systems',
                'industry': 'Healthcare & Clinical SaaS',
                'status': 'active',
                'created_by_auditor': lead_auditor,
                'contact_email': 'privacy@everesthealth.local',
            },
        )

        # Assign frameworks if available
        all_fws = list(Framework.objects.all())
        if all_fws:
            if not org_fintech.assigned_frameworks.exists():
                org_fintech.assigned_frameworks.set(all_fws[:4])
            if not org_health.assigned_frameworks.exists():
                org_health.assigned_frameworks.set(all_fws[:3])

        dept_fintech = org_fintech.get_default_department()
        dept_health = org_health.get_default_department()

        comp_fintech, _ = User.objects.get_or_create(
            username='compliance_fintech',
            defaults={
                'email': 'officer@himalayanfintech.local',
                'first_name': 'Rohan',
                'last_name': 'Thapa',
                'role': User.ROLE_COMPLIANCE_OFFICER,
                'account_status': 'active',
                'department': dept_fintech,
            },
        )
        comp_fintech.set_password('P@ssw0rd1234')
        comp_fintech.role = User.ROLE_COMPLIANCE_OFFICER
        comp_fintech.department = dept_fintech
        comp_fintech.must_change_password = False
        comp_fintech.save()

        comp_health, _ = User.objects.get_or_create(
            username='compliance_health',
            defaults={
                'email': 'officer@everesthealth.local',
                'first_name': 'Suman',
                'last_name': 'Adhikari',
                'role': User.ROLE_COMPLIANCE_OFFICER,
                'account_status': 'active',
                'department': dept_health,
            },
        )
        comp_health.set_password('P@ssw0rd1234')
        comp_health.role = User.ROLE_COMPLIANCE_OFFICER
        comp_health.department = dept_health
        comp_health.must_change_password = False
        comp_health.save()

        # Memberships
        OrganizationMember.objects.get_or_create(
            user=lead_auditor, organization=org_fintech,
            defaults={'role_in_org': User.ROLE_LEAD_AUDITOR, 'invited_by': superadmin},
        )
        OrganizationMember.objects.get_or_create(
            user=lead_auditor, organization=org_health,
            defaults={'role_in_org': User.ROLE_LEAD_AUDITOR, 'invited_by': superadmin},
        )
        OrganizationMember.objects.get_or_create(
            user=audit_assistant, organization=org_fintech,
            defaults={'role_in_org': User.ROLE_AUDIT_ASSISTANT, 'invited_by': lead_auditor},
        )
        OrganizationMember.objects.get_or_create(
            user=comp_fintech, organization=org_fintech,
            defaults={'role_in_org': User.ROLE_COMPLIANCE_OFFICER, 'invited_by': lead_auditor},
        )
        OrganizationMember.objects.get_or_create(
            user=comp_health, organization=org_health,
            defaults={'role_in_org': User.ROLE_COMPLIANCE_OFFICER, 'invited_by': lead_auditor},
        )

        # Sample tenant data (only if org has no audits yet)
        cat, _ = RiskCategory.objects.get_or_create(name='Cybersecurity')
        today = date.today()

        for org, dept, officer, tag in (
            (org_fintech, dept_fintech, comp_fintech, 'HF'),
            (org_health, dept_health, comp_health, 'EH'),
        ):
            if not Asset.objects.filter(organization=org).exists():
                Asset.objects.create(
                    name=f'{org.name} Core Production DB',
                    asset_type='software',
                    criticality=4,
                    owner_dept=dept,
                    owner_user=officer,
                    organization=org,
                    description=f'Primary tenant database cluster for {org.name}.',
                )
            if not Control.objects.filter(organization=org).exists():
                Control.objects.create(
                    code=f'CTL-{tag}-001',
                    name=f'{org.name} MFA & PAM Enforcement',
                    status='implemented',
                    lifecycle_status='operational',
                    effectiveness_rating='effective',
                    last_tested=today - timedelta(days=10),
                    owner_dept=dept,
                    owner_user=officer,
                    organization=org,
                )
            if not Risk.objects.filter(organization=org).exists():
                Risk.objects.create(
                    title=f'{org.name} Unencrypted Backup Exposure',
                    category=cat,
                    likelihood=4,
                    impact=4,
                    owner_dept=dept,
                    owner_user=officer,
                    organization=org,
                )
            if not Audit.objects.filter(organization=org).exists():
                audit = Audit.objects.create(
                    name=f'{org.name} ISO 27001 Surveillance Audit',
                    audit_type='external',
                    status='in_progress',
                    auditor_lead=lead_auditor,
                    owner_dept=dept,
                    organization=org,
                    start_date=today - timedelta(days=5),
                    end_date=today + timedelta(days=25),
                )
                ev = EvidenceItem.objects.create(
                    title=f'{org.name} Access Control Matrix Export',
                    evidence_type='export',
                    audit=audit,
                    owner_user=officer,
                    owner_dept=dept,
                    organization=org,
                    review_status='ready_for_review',
                    notes='Submitted by Compliance Officer for auditor verification.',
                )
                ReviewComment.objects.create(
                    organization=org,
                    evidence=ev,
                    author=officer,
                    body='Uploaded Q4 access matrix for preliminary review.',
                )
                finding = AuditFinding.objects.create(
                    title=f'{org.name} Missing MFA on Legacy Admin Portal',
                    severity='high',
                    status='open',
                    source='external_audit',
                    audit=audit,
                    owner_user=officer,
                    owner_dept=dept,
                    organization=org,
                    due_date=today + timedelta(days=14),
                )
                Ticket.objects.create(
                    title=f'{org.name} Remediate MFA Finding',
                    source='audit',
                    priority=3,
                    status='assigned',
                    owner_dept=dept,
                    assigned_to=officer,
                    assigned_by=lead_auditor,
                    organization=org,
                    due_date=today + timedelta(days=10),
                )

        self.stdout.write(self.style.SUCCESS(
            'Seeded multi-tenant client organizations (Himalayan FinTech Ltd., Everest Health Systems) '
            'and 4-tier RBAC users (password: P@ssw0rd1234).'
        ))
