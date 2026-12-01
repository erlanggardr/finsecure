import uuid

from django.db import migrations


def backfill_document_versions(apps, schema_editor):
    StoredObject = apps.get_model("vault", "StoredObject")
    DocumentVersion = apps.get_model("vault", "DocumentVersion")

    existing_object_ids = set(
        DocumentVersion.objects.values_list("stored_object_id", flat=True)
    )
    to_create = []
    for obj in StoredObject.objects.all().iterator():
        if obj.id in existing_object_ids:
            continue
        to_create.append(
            DocumentVersion(
                id=uuid.uuid4(),
                logical_document_id=obj.id,
                stored_object_id=obj.id,
                owner_id=obj.owner_id,
                category=obj.category,
                ordinal=1,
                byte_length=obj.plain_size,
                is_signed=False,
            )
        )
    if to_create:
        DocumentVersion.objects.bulk_create(to_create, ignore_conflicts=True)


def reverse_backfill(apps, schema_editor):
    DocumentVersion = apps.get_model("vault", "DocumentVersion")
    DocumentVersion.objects.filter(ordinal=1, is_signed=False, parent_version__isnull=True).delete()


class Migration(migrations.Migration):
    dependencies = [
        ("vault", "0004_documentversion_signedversionmetadata_and_more"),
    ]

    operations = [
        migrations.RunPython(backfill_document_versions, reverse_backfill),
    ]
