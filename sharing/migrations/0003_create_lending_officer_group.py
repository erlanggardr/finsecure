from django.db import migrations


def create_lending_officer_group(apps, schema_editor):
    Group = apps.get_model("auth", "Group")
    Group.objects.using(schema_editor.connection.alias).get_or_create(name="lending_officer")


class Migration(migrations.Migration):
    dependencies = [
        ("auth", "0012_alter_user_first_name_max_length"),
        ("sharing", "0002_alter_requesteditem_original_version"),
    ]

    operations = [
        # Keep the group and its memberships if this migration is reversed.
        migrations.RunPython(create_lending_officer_group, migrations.RunPython.noop),
    ]
