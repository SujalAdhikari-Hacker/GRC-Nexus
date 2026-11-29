from django.conf import settings
from django.db import migrations


def backfill_organizations(apps, schema_editor):
    Organization = apps.get_model('core', 'Organization')
    OrganizationMember = apps.get_model('core', 'OrganizationMember')
    Department = apps.get_model('core', 'Department')
    User = apps.get_model('core', 'User')
    OrganisationProfile = apps.get_model('core', 'OrganisationProfile')
    Notification = apps.get_model('core', 'Notification')
    Framework = apps.get_model('frameworks', 'Framework')

    anon_name = getattr(settings, 'ANONYMOUS_USER_NAME', 'AnonymousUser')

    # Ensure superusers carry the SUPERADMIN role
    User.objects.filter(is_superuser=True).update(
        role='SUPERADMIN', account_status='active', is_staff=True
    )

    has_existing_data = (
        Department.objects.filter(organization__isnull=True).exists()
        or apps.get_model('assets', 'Asset').objects.filter(organization__isnull=True).exists()
        or apps.get_model('risks', 'Risk').objects.filter(organization__isnull=True).exists()
    )
    if not has_existing_data:
        return

    superuser = User.objects.filter(is_superuser=True).order_by('id').first()
    default_org, _ = Organization.objects.get_or_create(
        slug='everest-corp',
        defaults={
            'name': 'Everest Corp',
            'industry': 'Financial Services',
            'status': 'active',
            'created_by_auditor': superuser,
        },
    )
    if Framework.objects.exists() and not default_org.assigned_frameworks.exists():
        default_org.assigned_frameworks.set(Framework.objects.all())

    Department.objects.filter(organization__isnull=True).update(organization=default_org)
    OrganisationProfile.objects.filter(organization__isnull=True).update(organization=default_org)
    Notification.objects.filter(organization__isnull=True).update(organization=default_org)

    for app_label, model_name in (
        ('assets', 'Asset'),
        ('vendors', 'Vendor'),
        ('policies', 'Policy'),
        ('controls', 'Control'),
        ('risks', 'Risk'),
        ('risks', 'RiskAppetite'),
        ('frameworks', 'ComplianceAssessment'),
        ('vulnerabilities', 'Finding'),
        ('kris', 'KRI'),
        ('audits', 'Audit'),
        ('audits', 'EvidenceItem'),
        ('audits', 'ControlTest'),
        ('audits', 'AuditFinding'),
        ('audits', 'ActionItem'),
        ('tickets', 'Ticket'),
        ('incidents', 'Incident'),
    ):
        model = apps.get_model(app_label, model_name)
        model.objects.filter(organization__isnull=True).update(organization=default_org)

    for user in User.objects.filter(is_superuser=False).exclude(username=anon_name):
        if not OrganizationMember.objects.filter(user=user).exists():
            org_id = default_org.pk
            if user.department_id:
                dept_org_id = Department.objects.filter(pk=user.department_id).values_list(
                    'organization_id', flat=True
                ).first()
                if dept_org_id:
                    org_id = dept_org_id
            OrganizationMember.objects.create(
                user=user,
                organization_id=org_id,
                role_in_org='COMPLIANCE_OFFICER',
                invited_by=superuser,
            )


def reverse_noop(apps, schema_editor):
    pass


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0024_organizationmember_alter_department_options_and_more'),
        ('assets', '0009_asset_organization_historicalasset_organization'),
        ('audits', '0016_actionitem_organization_audit_organization_and_more'),
        ('controls', '0008_control_organization_historicalcontrol_organization_and_more'),
        ('frameworks', '0005_complianceassessment_organization_and_more'),
        ('incidents', '0003_historicalincident_organization_and_more'),
        ('kris', '0003_historicalkri_organization_kri_organization'),
        ('policies', '0006_historicalpolicy_organization_policy_organization_and_more'),
        ('risks', '0008_historicalrisk_organization_and_more'),
        ('tickets', '0003_historicalticket_organization_ticket_organization_and_more'),
        ('vendors', '0009_historicalvendor_organization_vendor_organization_and_more'),
        ('vulnerabilities', '0009_finding_organization_historicalfinding_organization'),
    ]

    operations = [
        migrations.RunPython(backfill_organizations, reverse_noop),
    ]
