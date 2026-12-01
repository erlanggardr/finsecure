import django.db.models.deletion
from django.db import migrations, models

class Migration(migrations.Migration):
    initial = True

    dependencies = [
        ("key_management", "0001_initial")
    ]

    operations = [
        migrations.CreateModel(
            name="SigningCertificate",
            fields=[
                (
                    "id",
                    models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID",),   
                ),
                ("certificate_der", models.BinaryField()),
                (
                    "key_pair",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="signing_certificate",
                        to="key_management.userkeypair",
                    ),
                ),
            ],
        ),
    ]