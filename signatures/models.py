from django.db import models


class SigningCertificate(models.Model):
    key_pair = models.ForeignKey(
        "key_management.UserKeyPair",
        on_delete=models.CASCADE,
        related_name="signing_certificates",
    )
    certificate_der = models.BinaryField(editable=False)
