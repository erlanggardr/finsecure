from django.db import models

class SigningCertificate(models.Model):
    key_pair=models.OneToOneField(
        "key_management.UserKeyPair",
        on_delete=models.CASCADE,
        related_name="signing_certificate"
    )
    certificate_der = models.BinaryField(editable=False)