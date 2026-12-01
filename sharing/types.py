"""Service DTOs and canonical identifier/timestamp helpers for secure sharing."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .errors import ForbiddenError, InvalidInputError, LockedError

_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def normalize_id(value: Any, field_name: str = "id") -> str:
    """Validate and normalize an int, UUID, or printable identifier string."""
    if isinstance(value, uuid.UUID):
        return str(value)
    if is_exact_int(value):
        if value < 0:
            raise InvalidInputError(f"{field_name} must be non-negative")
        return str(value)
    if isinstance(value, str):
        if not value or len(value) > 128:
            raise InvalidInputError(f"{field_name} must be 1..128 characters")
        if value != value.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise InvalidInputError(f"{field_name} contains invalid characters")
        if _UUID_RE.match(value):
            return str(uuid.UUID(value))
        return value
    raise InvalidInputError(f"{field_name} must be an int, UUID, or string")


def parse_uuid(value: Any, field_name: str = "id") -> uuid.UUID:
    if isinstance(value, uuid.UUID):
        return value
    if isinstance(value, str):
        try:
            return uuid.UUID(value)
        except ValueError as exc:
            raise InvalidInputError(f"{field_name} must be a valid UUID") from exc
    raise InvalidInputError(f"{field_name} must be a valid UUID")


def canonical_utc_iso(value: datetime | str) -> str:
    """Return strict UTC ISO-8601 timestamp YYYY-MM-DDTHH:MM:SSZ."""
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise InvalidInputError("Timestamp must be timezone-aware")
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, str):
        if not _ISO_UTC_RE.match(value):
            raise InvalidInputError("Timestamp must match YYYY-MM-DDTHH:MM:SSZ")
        try:
            datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError as exc:
            raise InvalidInputError("Invalid calendar timestamp") from exc
        return value
    raise InvalidInputError("Timestamp must be a timezone-aware datetime or UTC ISO string")


def parse_utc_datetime(value: datetime | str) -> datetime:
    """Parse aware datetime or strict UTC ISO string into second-precision UTC datetime."""
    iso = canonical_utc_iso(value)
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def resolve_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise InvalidInputError("now must be a timezone-aware datetime")
    return now.astimezone(timezone.utc)


def extract_muk(actor: Any, unlock_context: Any, required_scope: str = "key_wrap") -> bytes:
    """Validate an UnlockContext for actor and extract its transient MUK bytes.

    Works with P2's key_management.types.UnlockContext as well as compatible
    test unlock contexts exposing `_require_muk(user_id, scope)`.
    """
    if actor is None or not getattr(actor, "is_authenticated", False) or not getattr(actor, "pk", None):
        raise ForbiddenError("Authenticated actor is required")
    if unlock_context is None:
        raise LockedError("Vault unlock context is required")
    if isinstance(unlock_context, (bytes, bytearray, memoryview)):
        raise InvalidInputError("unlock_context must be an UnlockContext, not raw key bytes")
    require_fn = getattr(unlock_context, "_require_muk", None)
    if not callable(require_fn):
        raise InvalidInputError("Invalid unlock_context")

    scope_arg: Any = required_scope
    scopes = getattr(unlock_context, "scopes", None)
    if scopes:
        sample = next(iter(scopes))
        sample_cls = type(sample)
        if sample_cls is not str:
            try:
                scope_arg = sample_cls(required_scope)
            except ValueError:
                raise ForbiddenError(f"Unlock context lacks required scope: {required_scope}") from None

    muk = require_fn(actor.pk, scope_arg)
    if not isinstance(muk, bytes) or len(muk) != 32:
        raise LockedError("Unlocked vault key is unavailable")
    return muk


@dataclass(frozen=True)
class DocumentBytes:
    """Decrypted document payload returned to authorized P1/P4 backend callers."""

    version_id: str
    filename: str
    content_type: str
    data: bytes

    def __repr__(self) -> str:
        return (
            f"DocumentBytes(version_id={self.version_id!r}, filename={self.filename!r}, "
            f"content_type={self.content_type!r}, data_len={len(self.data)})"
        )


@dataclass(frozen=True)
class SignedVersionSummaryDTO:
    """Display-only signature summary cached on a signed DocumentVersion."""

    signer_fingerprint: str
    field_name: str
    signed_at_claimed: str | None
    metadata: dict[str, Any]


@dataclass(frozen=True)
class VersionDTO:
    version_id: str
    logical_document_id: str
    owner_id: str
    category: str
    ordinal: int
    parent_version_id: str | None
    filename: str
    content_type: str
    byte_length: int
    is_signed: bool
    created_at: str
    signature_summary: SignedVersionSummaryDTO | None = None


@dataclass(frozen=True)
class RequestableVersionDTO:
    """Minimal non-secret metadata visible to an authorized lending officer."""

    version_id: str
    logical_document_id: str
    category: str
    category_label: str
    ordinal: int
    is_signed: bool
    byte_length: int
    created_at: str


@dataclass(frozen=True)
class RequestedItemDTO:
    version_id: str
    logical_document_id: str
    category: str
    ordinal: int
    is_signed: bool
    byte_length: int


@dataclass(frozen=True)
class RequestDTO:
    request_id: str
    borrower_id: str
    requester_id: str
    loan_id: str
    reason: str
    state: str
    created_at: str
    decided_at: str | None
    decided_by_id: str | None
    items: tuple[RequestedItemDTO, ...]


@dataclass(frozen=True)
class SharedItemDTO:
    shared_item_id: str
    grant_id: str
    source_version_id: str
    filename: str
    content_type: str
    category: str
    byte_length: int
    is_signed: bool
    created_at: str


@dataclass(frozen=True)
class GrantDTO:
    grant_id: str
    request_id: str
    loan_id: str
    owner_id: str
    recipient_id: str
    state: str
    effective_state: str
    expires_at: str
    recipient_key_id: str
    recipient_key_fingerprint: str
    has_key_import: bool
    envelope_issued: bool
    created_at: str
    revoked_at: str | None
    items: tuple[SharedItemDTO, ...]


@dataclass(frozen=True)
class AuditEventDTO:
    event_id: str
    actor_id: str | None
    event_type: str
    outcome: str
    reason_code: str
    request_id: str | None
    grant_id: str | None
    shared_item_id: str | None
    version_id: str | None
    metadata: dict[str, Any]
    created_at: str


__all__ = [
    "is_exact_int",
    "normalize_id",
    "parse_uuid",
    "canonical_utc_iso",
    "parse_utc_datetime",
    "resolve_now",
    "extract_muk",
    "DocumentBytes",
    "SignedVersionSummaryDTO",
    "VersionDTO",
    "RequestableVersionDTO",
    "RequestedItemDTO",
    "RequestDTO",
    "SharedItemDTO",
    "GrantDTO",
    "AuditEventDTO",
]
