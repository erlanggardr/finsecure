"""Database models for per-user, purpose-bound asymmetric key pairs."""

import uuid

from django.conf import settings
from django.db import models

from .types import AEAD_ALGORITHM, AEAD_VERSION, KeyPurpose, KeyStatus, RSA_ALGORITHM_NAME


class UserKeyPair(models.Model):
    """Stores public RSA-3072 metadata and MUK-authenticated encrypted PKCS#8 private keys."""

    SHARING = KeyPurpose.SHARING.value
    SIGNING = KeyPurpose.SIGNING.value
    PURPOSE_CHOICES = [
        (SHARING, "Sharing (RSA-OAEP)"),
        (SIGNING, "Signing (PDF / X.509)"),
    ]

    ACTIVE = KeyStatus.ACTIVE.value
    RETIRED = KeyStatus.RETIRED.value
    STATUS_CHOICES = [
        (ACTIVE, "Active"),
        (RETIRED, "Retired"),
    ]

    key_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="asymmetric_keypairs",
    )
    purpose = models.CharField(max_length=16, choices=PURPOSE_CHOICES)
    key_algorithm = models.CharField(max_length=32, default=RSA_ALGORITHM_NAME)
    public_key_pem = models.TextField()
    public_fingerprint = models.CharField(max_length=64, unique=True)
    encrypted_private_key = models.BinaryField()
    wrap_nonce = models.BinaryField(max_length=12)
    wrap_version = models.PositiveSmallIntegerField(default=AEAD_VERSION)
    wrap_algorithm = models.CharField(max_length=32, default=AEAD_ALGORITHM)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=ACTIVE)
    created_at = models.DateTimeField(auto_now_add=True)
    retired_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["user", "purpose"],
                condition=models.Q(status="ACTIVE"),
                name="uniq_active_keypair_per_user_purpose",
            ),
        ]
        indexes = [
            models.Index(fields=["user", "purpose", "status"], name="km_user_purpose_status_idx"),
            models.Index(fields=["public_fingerprint"], name="km_pub_fp_idx"),
        ]

    def __str__(self) -> str:
        return f"UserKeyPair(key_id={self.key_id}, user_id={self.user_id}, purpose={self.purpose}, status={self.status})"

    __repr__ = __str__
