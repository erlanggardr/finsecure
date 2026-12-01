"""Append-only audit helper with strict metadata sanitization."""

from __future__ import annotations

import logging
import uuid
from typing import Any

from .models import ShareAuditEvent

log = logging.getLogger(__name__)

_FORBIDDEN_KEY_FRAGMENTS = (
    "secret",
    "password",
    "passphrase",
    "plaintext",
    "private",
    "muk",
    "dek",
    "kek",
    "ssk",
    "wrapped_ssk",
    "ciphertext",
    "raw_key",
    "token",
    "data",
    "pdf_bytes",
)


def _is_forbidden_key(key: str) -> bool:
    lowered = key.lower()
    return any(frag in lowered for frag in _FORBIDDEN_KEY_FRAGMENTS)


def _sanitize_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, str):
        if "BEGIN " in value and "PRIVATE KEY" in value:
            return "[redacted]"
        return value[:256]
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value[:50]]
    if isinstance(value, dict):
        return sanitize_audit_metadata(value)
    return str(value)[:256]


def sanitize_audit_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if not metadata:
        return {}
    clean: dict[str, Any] = {}
    for key, value in metadata.items():
        if not isinstance(key, str) or _is_forbidden_key(key):
            continue
        if isinstance(value, (bytes, bytearray, memoryview)):
            continue
        clean[key[:64]] = _sanitize_value(value)
    return clean


def _coerce_uuid(value: Any) -> uuid.UUID | None:
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError):
        return None


def record_audit_event(
    *,
    actor: Any = None,
    event_type: str,
    outcome: str,
    reason_code: str = "",
    request_id: Any = None,
    grant_id: Any = None,
    shared_item_id: Any = None,
    version_id: Any = None,
    metadata: dict[str, Any] | None = None,
) -> ShareAuditEvent | None:
    """Append an immutable audit event with safe non-secret metadata."""
    actor_id = None
    if actor is not None and getattr(actor, "is_authenticated", False) and getattr(actor, "pk", None):
        actor_id = actor.pk
    try:
        return ShareAuditEvent.objects.create(
            actor_id=actor_id,
            event_type=event_type,
            outcome=outcome,
            reason_code=(reason_code or "")[:48],
            request_id=_coerce_uuid(request_id),
            grant_id=_coerce_uuid(grant_id),
            shared_item_id=_coerce_uuid(shared_item_id),
            version_id=_coerce_uuid(version_id),
            metadata=sanitize_audit_metadata(metadata),
        )
    except Exception:
        log.exception("Failed to write share audit event %s", event_type)
        return None


__all__ = ["sanitize_audit_metadata", "record_audit_event"]
