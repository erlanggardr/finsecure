import uuid

from django.conf import settings
from django.db import models

from . import keys


class UserKey(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="vault_key")
    kdf_salt = models.BinaryField(max_length=keys.SALT_SIZE)
    wrapped_muk = models.BinaryField(max_length=64)
    kdf_iterations = models.PositiveIntegerField(default=keys.KEK_ITERATIONS)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"UserKey({self.user_id})"


def blob_path(instance, filename):
    """Opaque on-disk name"""
    cipher = filename.rsplit(".", 1)[-1]
    return f"objects/{uuid.uuid4().hex}.{cipher}"


class StoredObject(models.Model):
    """One sealed item. The three ciphertext copies."""

    PROFILE = "PROFILE"
    ID_CARD = "ID_CARD"
    OFFICE = "OFFICE"
    VIDEO = "VIDEO"
    LOAN = "LOAN"
    CATEGORIES = [
        (PROFILE, "Personal data"),
        (ID_CARD, "ID card image"),
        (OFFICE, "Office document"),
        (VIDEO, "Video"),
        (LOAN, "Loan request"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="vault_objects")
    category = models.CharField(max_length=16, choices=CATEGORIES)
    created_at = models.DateTimeField(auto_now_add=True)
    plain_size = models.PositiveBigIntegerField()
    wrapped_dek = models.BinaryField()
    digest = models.BinaryField(max_length=32)
    meta = models.BinaryField()

    aes_inline = models.BinaryField(null=True, blank=True)
    des_inline = models.BinaryField(null=True, blank=True)
    rc4_inline = models.BinaryField(null=True, blank=True)
    aes_file = models.FileField(upload_to=blob_path, blank=True, max_length=255)
    des_file = models.FileField(upload_to=blob_path, blank=True, max_length=255)
    rc4_file = models.FileField(upload_to=blob_path, blank=True, max_length=255)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["owner", "category"])]

    def __str__(self):
        return f"StoredObject({self.id}, {self.category})"


class DocumentVersion(models.Model):
    """Immutable version record pointing to one encrypted StoredObject."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    logical_document_id = models.UUIDField(db_index=True)
    stored_object = models.OneToOneField(
        StoredObject,
        on_delete=models.CASCADE,
        related_name="document_version",
    )
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="document_versions",
    )
    category = models.CharField(max_length=16, choices=StoredObject.CATEGORIES)
    ordinal = models.PositiveIntegerField()
    parent_version = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="child_versions",
    )
    filename = models.CharField(max_length=120, blank=True, default="")
    content_type = models.CharField(max_length=128, blank=True, default="")
    byte_length = models.PositiveBigIntegerField()
    is_signed = models.BooleanField(default=False)
    idempotency_key = models.CharField(max_length=128, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["logical_document_id", "ordinal"]
        constraints = [
            models.UniqueConstraint(
                fields=["logical_document_id", "ordinal"],
                name="uniq_docversion_logical_ordinal",
            ),
            models.UniqueConstraint(
                fields=["owner", "parent_version", "idempotency_key"],
                condition=models.Q(idempotency_key__isnull=False),
                name="uniq_docversion_sign_idempotency",
            ),
        ]
        indexes = [
            models.Index(fields=["owner", "category"]),
            models.Index(fields=["owner", "logical_document_id", "ordinal"]),
        ]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError("DocumentVersion records are immutable once persisted.")
        super().save(*args, **kwargs)

    def __str__(self):
        return f"DocumentVersion({self.id}, v{self.ordinal}, signed={self.is_signed})"


class SignedVersionMetadata(models.Model):
    """Display cache of signature metadata returned by the PDF signing service.

    Never authoritative for signature validity or trust; real verification must
    always parse the decrypted PDF bytes directly.
    """

    version = models.OneToOneField(
        DocumentVersion,
        on_delete=models.CASCADE,
        related_name="signed_metadata",
    )
    parent_version = models.ForeignKey(
        DocumentVersion,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="signed_derivatives",
    )
    signer_fingerprint = models.CharField(max_length=128)
    signature_field_name = models.CharField(max_length=128)
    signed_at_claimed = models.DateTimeField(null=True, blank=True)
    summary_metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError("SignedVersionMetadata records are immutable once persisted.")
        super().save(*args, **kwargs)

    def __str__(self):
        return f"SignedVersionMetadata({self.version_id}, {self.signature_field_name})"
