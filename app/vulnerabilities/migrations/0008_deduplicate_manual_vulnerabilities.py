from django.db import migrations
from django.db.models import Q


def deduplicate_manual_vulnerabilities(apps, schema_editor):
    Vulnerability = apps.get_model('vulnerabilities', 'Vulnerability')
    Finding = apps.get_model('vulnerabilities', 'Finding')

    un_cved = (
        Vulnerability.objects.filter(Q(cve_id__isnull=True) | Q(cve_id=''))
        .order_by('pk')
    )
    groups = {}
    for vuln in un_cved:
        key = (vuln.title or '').strip().lower()
        if not key:
            continue
        groups.setdefault(key, []).append(vuln)

    for dupes in groups.values():
        if len(dupes) <= 1:
            continue
        canonical = dupes[0]
        for dup in dupes[1:]:
            for finding in Finding.objects.filter(vulnerability_id=dup.pk):
                collision = Finding.objects.filter(
                    vulnerability_id=canonical.pk,
                    asset_id=finding.asset_id,
                    port=finding.port,
                ).exists()
                if collision:
                    finding.delete()
                else:
                    finding.vulnerability_id = canonical.pk
                    finding.save(update_fields=['vulnerability'])
            dup.delete()


class Migration(migrations.Migration):

    dependencies = [
        ('vulnerabilities', '0007_recompute_finding_composite_scores'),
    ]

    operations = [
        migrations.RunPython(deduplicate_manual_vulnerabilities, migrations.RunPython.noop),
    ]
