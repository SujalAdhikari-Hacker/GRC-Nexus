import hashlib
import posixpath

from django.core.files.storage import default_storage
from django.db import migrations
from django.db.models import Max


def backfill_evidence_versions(apps, schema_editor):
    EvidenceItem = apps.get_model('audits', 'EvidenceItem')
    EvidenceVersion = apps.get_model('audits', 'EvidenceVersion')

    items = EvidenceItem.objects.exclude(attachment='').exclude(attachment__isnull=True).order_by('pk')
    for item in items:
        path = item.attachment.name if item.attachment else ''
        if not path:
            continue
        if EvidenceVersion.objects.filter(evidence_id=item.pk, file_path=path).exists():
            continue
        try:
            with default_storage.open(path, 'rb') as fh:
                data = fh.read()
        except OSError:
            continue
        digest = hashlib.sha256(data).hexdigest()
        max_ver = (
            EvidenceVersion.objects.filter(evidence_id=item.pk)
            .aggregate(m=Max('version'))['m']
            or 0
        )
        EvidenceVersion.objects.create(
            evidence_id=item.pk,
            version=max_ver + 1,
            file_path=path,
            file_name=posixpath.basename(path)[:255],
            size_bytes=len(data),
            sha256=digest,
            uploaded_by_id=item.updated_by_id or item.created_by_id,
        )


class Migration(migrations.Migration):

    dependencies = [
        ('audits', '0013_alter_controltest_result_and_more'),
    ]

    operations = [
        migrations.RunPython(backfill_evidence_versions, migrations.RunPython.noop),
    ]
