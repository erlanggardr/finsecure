"""Data models for consent-based document sharing, grants, key imports, and audit."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone as dt_timezone

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import F, Q
from django.utils import timezone


class LoanOfficerAssignment(models.Model):
    """Authoritative loan-to-officer assignment scoped to a specific borrower."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    loan_id = models.CharField(max_length=64, db_index=True)
    borrower = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="borrower_loan_assignments",
    )
    officer = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="officer_loan_assignments",
    )
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["loan_id", "officer"],
                name="uniq_loan_officer_assignment",
            ),
            models.CheckConstraint(
                condition=~Q(borrower=F("officer")),
                name="chk_loan_officer_not_borrower",
            ),
        ]
        indexes = [
            models.Index(fields=["officer", "is_active"]),
            models.Index(fields=["loan_id", "borrower", "is_active"]),
        ]

    @staticmethod
    def submitted_loan_id(loan_id, borrower_id):
        from vault.models import StoredObject

        try:
            loan_pk = uuid.UUID(str(loan_id))
            exists = StoredObject.objects.filter(pk=loan_pk, owner_id=borrower_id, category=StoredObject.LOAN).exists()
        except (ValueError, TypeError):
            return None
        return str(loan_pk) if exists else None

    def clean(self):
        super().clean()
        loan_id = self.submitted_loan_id(self.loan_id, self.borrower_id)
        if loan_id is not None:
            self.loan_id = loan_id
        elif self.is_active or self._state.adding:
            raise ValidationError({"loan_id": "Enter the ID of an existing loan submitted by this borrower."})

    def save(self, *args, **kwargs):
        self.clean()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"LoanOfficerAssignment(loan={self.loan_id}, officer={self.officer_id}, active={self.is_active})"


class ShareRequest(models.Model):
    """Officer's request to access specific immutable document versions of a borrower."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    CANCELLED = "CANCELLED"
    STATE_CHOICES = [
        (PENDING, "Pending"),
        (APPROVED, "Approved"),
        (REJECTED, "Rejected"),
        (CANCELLED, "Cancelled"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    borrower = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="incoming_share_requests",
    )
    requester = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="outgoing_share_requests",
    )
    loan_id = models.CharField(max_length=64, db_index=True)
    reason = models.CharField(max_length=500)
    state = models.CharField(
        max_length=16,
        choices=STATE_CHOICES,
        default=PENDING,
        db_index=True,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    decided_at = models.DateTimeField(null=True, blank=True)
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="decided_share_requests",
    )

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.CheckConstraint(
                condition=~Q(borrower=F("requester")),
                name="chk_share_request_no_self_request",
            ),
        ]
        indexes = [
            models.Index(fields=["borrower", "state"]),
            models.Index(fields=["requester", "state"]),
            models.Index(fields=["loan_id", "state"]),
        ]
        permissions = [
            ("request_document_share", "Can request access to borrower documents"),
        ]

    def __str__(self):
        return f"ShareRequest({self.id}, {self.state})"


class RequestedItem(models.Model):
    """Immutable document version requested within a ShareRequest."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    request = models.ForeignKey(
        ShareRequest,
        on_delete=models.CASCADE,
        related_name="requested_items",
    )
    original_version = models.ForeignKey(
        "vault.DocumentVersion",
        on_delete=models.RESTRICT,
        related_name="share_requests",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["request", "original_version"],
                name="uniq_requested_item_request_version",
            ),
        ]

    def __str__(self):
        return f"RequestedItem(req={self.request_id}, ver={self.original_version_id})"


class ShareGrant(models.Model):
    """Approved sharing grant binding owner, recipient, expiry, and wrapped SSK."""

    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"  # Derived dynamically from now >= expires_at
    STATE_CHOICES = [
        (ACTIVE, "Active"),
        (REVOKED, "Revoked"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    request = models.OneToOneField(
        ShareRequest,
        on_delete=models.CASCADE,
        related_name="grant",
    )
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="owned_share_grants",
    )
    recipient = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="received_share_grants",
    )
    state = models.CharField(
        max_length=16,
        choices=STATE_CHOICES,
        default=ACTIVE,
        db_index=True,
    )
    expires_at = models.DateTimeField(db_index=True)
    # JSON-serialized WrappedBlob encrypted under owner's MUK; never raw SSK.
    owner_wrapped_ssk = models.TextField()
    recipient_key_id = models.CharField(max_length=64)
    recipient_key_fingerprint = models.CharField(max_length=128)
    recipient_public_pem = models.TextField()
    # Stable encrypted RSA-OAEP KeyEnvelope issued by owner; never raw SSK.
    issued_envelope_json = models.TextField(blank=True, default="")
    issued_envelope_sha256 = models.CharField(max_length=64, blank=True, default="")
    envelope_issued_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="revoked_share_grants",
    )

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.CheckConstraint(
                condition=~Q(owner=F("recipient")),
                name="chk_share_grant_no_self_grant",
            ),
        ]
        indexes = [
            models.Index(fields=["owner", "state"]),
            models.Index(fields=["recipient", "state", "expires_at"]),
        ]

    def effective_state(self, now: datetime | None = None) -> str:
        if self.state == self.REVOKED:
            return self.REVOKED
        current = (now or timezone.now()).astimezone(dt_timezone.utc)
        if current >= self.expires_at.astimezone(dt_timezone.utc):
            return self.EXPIRED
        return self.ACTIVE

    def __str__(self):
        return f"ShareGrant({self.id}, {self.state})"


class SharedItem(models.Model):
    """One AES-256-GCM encrypted document copy belonging to a ShareGrant."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    grant = models.ForeignKey(
        ShareGrant,
        on_delete=models.CASCADE,
        related_name="shared_items",
    )
    source_version = models.ForeignKey(
        "vault.DocumentVersion",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="shared_copies",
    )
    source_version_uid = models.UUIDField(db_index=True)
    storage_ref = models.CharField(max_length=255, unique=True)
    nonce = models.BinaryField(max_length=12)
    algorithm_version = models.PositiveSmallIntegerField(default=1)
    algorithm = models.CharField(max_length=32, default="AES-256-GCM")
    ciphertext_length = models.PositiveBigIntegerField()
    byte_length = models.PositiveBigIntegerField()
    filename = models.CharField(max_length=120)
    content_type = models.CharField(max_length=128)
    category = models.CharField(max_length=16, blank=True, default="")
    is_signed = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["grant", "source_version_uid"],
                name="uniq_shared_item_grant_source",
            ),
            models.UniqueConstraint(
                fields=["grant", "nonce"],
                name="uniq_shared_item_grant_nonce",
            ),
        ]
        indexes = [
            models.Index(fields=["grant", "id"]),
        ]

    def __str__(self):
        return f"SharedItem({self.id}, grant={self.grant_id})"


class RecipientKeyImport(models.Model):
    """Recipient's MUK-wrapped SSK imported from a verified RSA-OAEP KeyEnvelope."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    grant = models.ForeignKey(
        ShareGrant,
        on_delete=models.CASCADE,
        related_name="key_imports",
    )
    recipient = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="imported_share_keys",
    )
    recipient_key_id = models.CharField(max_length=64)
    envelope_sha256 = models.CharField(max_length=64)
    # JSON-serialized WrappedBlob encrypted under recipient's MUK; never raw SSK.
    recipient_wrapped_ssk = models.TextField()
    imported_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["grant", "recipient"],
                name="uniq_recipient_key_import_grant_recipient",
            ),
        ]
        indexes = [
            models.Index(fields=["recipient", "grant"]),
        ]

    def __str__(self):
        return f"RecipientKeyImport(grant={self.grant_id}, recipient={self.recipient_id})"


class ShareAuditEvent(models.Model):
    """Append-only security audit record; never stores plaintext or secret bytes."""

    OUTCOME_SUCCESS = "SUCCESS"
    OUTCOME_DENIED = "DENIED"
    OUTCOME_FAILED = "FAILED"
    OUTCOME_CHOICES = [
        (OUTCOME_SUCCESS, "Success"),
        (OUTCOME_DENIED, "Denied"),
        (OUTCOME_FAILED, "Failed"),
    ]

    EVENT_CHOICES = [
        ("SHARE_REQUEST_CREATED", "Share request created"),
        ("SHARE_REQUEST_DENIED", "Share request denied"),
        ("SHARE_REQUEST_CANCELLED", "Share request cancelled"),
        ("SHARE_DECISION_APPROVED", "Share request approved"),
        ("SHARE_DECISION_REJECTED", "Share request rejected"),
        ("SHARE_DECISION_DENIED", "Share decision denied"),
        ("ENVELOPE_EXPORTED", "Key envelope exported"),
        ("ENVELOPE_EXPORT_DENIED", "Key envelope export denied"),
        ("ENVELOPE_IMPORTED", "Key envelope imported"),
        ("ENVELOPE_IMPORT_FAILED", "Key envelope import failed"),
        ("SHARED_DOCUMENT_READ", "Shared document read"),
        ("SHARED_DOCUMENT_READ_DENIED", "Shared document read denied"),
        ("SHARED_DOCUMENT_INTEGRITY_FAILED", "Shared document integrity failure"),
        ("SHARE_GRANT_REVOKED", "Share grant revoked"),
        ("SHARE_GRANT_REVOKE_DENIED", "Share grant revoke denied"),
        ("OWNED_VERSION_READ", "Owned version read"),
        ("OWNED_VERSION_READ_DENIED", "Owned version read denied"),
        ("SIGNED_VERSION_SAVED", "Signed version saved"),
        ("SIGNED_VERSION_SAVE_FAILED", "Signed version save failed"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="share_audit_events",
    )
    event_type = models.CharField(max_length=48, choices=EVENT_CHOICES, db_index=True)
    outcome = models.CharField(max_length=16, choices=OUTCOME_CHOICES, db_index=True)
    reason_code = models.CharField(max_length=48, blank=True, default="")
    request_id = models.UUIDField(null=True, blank=True, db_index=True)
    grant_id = models.UUIDField(null=True, blank=True, db_index=True)
    shared_item_id = models.UUIDField(null=True, blank=True, db_index=True)
    version_id = models.UUIDField(null=True, blank=True, db_index=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["actor", "created_at"]),
            models.Index(fields=["grant_id", "event_type"]),
            models.Index(fields=["request_id", "event_type"]),
        ]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError("ShareAuditEvent records are append-only and cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError("ShareAuditEvent records are append-only and cannot be deleted.")

    def __str__(self):
        return f"ShareAuditEvent({self.event_type}, {self.outcome})"
