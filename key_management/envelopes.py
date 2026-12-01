"""RSA-3072 OAEP key envelope creation, strict schema validation, and unwrapping."""

from __future__ import annotations

import hmac
import json
from datetime import datetime, timezone
from typing import Any

from .errors import (
    ExpiredError,
    ForbiddenError,
    IntegrityFailedError,
    InvalidInputError,
    KeyMismatchError,
    RevokedError,
)
from .primitives import (
    AES_KEY_SIZE,
    RSA_CIPHERTEXT_SIZE,
    parse_and_validate_public_pem,
    rsa_oaep_encrypt,
)
from .types import (
    ENVELOPE_ALGORITHM,
    ENVELOPE_VERSION,
    MAX_ENVELOPE_JSON_BYTES,
    KeyEnvelope,
    KeyPurpose,
    KeyStatus,
    PrivateKeyHandle,
    PublicKeyRef,
    UnlockContext,
    UnlockScope,
    WrapPurpose,
    WrappedBlob,
    b64_decode_strict,
    canonical_json_bytes,
    canonical_utc_iso,
    is_exact_int,
    normalize_id,
    parse_canonical_utc_iso,
)
from .wrapping import wrap_for_user

_ENVELOPE_FIELDS = frozenset(
    {
        "v",
        "alg",
        "grant_id",
        "owner_id",
        "recipient_id",
        "recipient_key_id",
        "expires_at",
        "wrapped_ssk",
    }
)


def _current_utc(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise InvalidInputError("now must be a timezone-aware datetime")
    return now.astimezone(timezone.utc)


def build_envelope_label(
    grant_id: str,
    owner_id: str,
    recipient_id: str,
    recipient_key_id: str,
    expires_at_iso: str,
    *,
    version: int = ENVELOPE_VERSION,
    algorithm: str = ENVELOPE_ALGORITHM,
) -> bytes:
    """Canonical OAEP label binding envelope metadata to the RSA-OAEP ciphertext."""
    return canonical_json_bytes(
        {
            "context": "finsecure-key-envelope-v1",
            "v": version,
            "alg": algorithm,
            "grant_id": grant_id,
            "owner_id": owner_id,
            "recipient_id": recipient_id,
            "recipient_key_id": recipient_key_id,
            "expires_at": expires_at_iso,
        }
    )


def parse_envelope(raw: KeyEnvelope | dict[str, Any] | str | bytes) -> KeyEnvelope:
    """Validate size, JSON schema, version/algorithm allowlist, ISO timestamp, and strict Base64."""
    if isinstance(raw, KeyEnvelope):
        if not is_exact_int(raw.v) or raw.v != ENVELOPE_VERSION:
            raise InvalidInputError("Unsupported envelope version")
        if raw.alg != ENVELOPE_ALGORITHM:
            raise InvalidInputError("Unsupported envelope algorithm")
        grant_id = normalize_id(raw.grant_id, "grant_id")
        owner_id = normalize_id(raw.owner_id, "owner_id")
        recipient_id = normalize_id(raw.recipient_id, "recipient_id")
        recipient_key_id = normalize_id(raw.recipient_key_id, "recipient_key_id")
        expires_at = canonical_utc_iso(raw.expires_at)
        if not isinstance(raw.wrapped_ssk, bytes) or len(raw.wrapped_ssk) != RSA_CIPHERTEXT_SIZE:
            raise InvalidInputError(f"wrapped_ssk must be {RSA_CIPHERTEXT_SIZE} bytes")
        return KeyEnvelope(
            v=ENVELOPE_VERSION,
            alg=ENVELOPE_ALGORITHM,
            grant_id=grant_id,
            owner_id=owner_id,
            recipient_id=recipient_id,
            recipient_key_id=recipient_key_id,
            expires_at=expires_at,
            wrapped_ssk=raw.wrapped_ssk,
        )

    if isinstance(raw, bytes):
        if len(raw) > MAX_ENVELOPE_JSON_BYTES:
            raise InvalidInputError("Envelope JSON exceeds maximum size")
        try:
            raw_str = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidInputError("Envelope JSON must be valid UTF-8") from exc
        try:
            data = json.loads(raw_str)
        except json.JSONDecodeError as exc:
            raise InvalidInputError("Invalid envelope JSON") from exc
    elif isinstance(raw, str):
        if len(raw.encode("utf-8")) > MAX_ENVELOPE_JSON_BYTES:
            raise InvalidInputError("Envelope JSON exceeds maximum size")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise InvalidInputError("Invalid envelope JSON") from exc
    elif isinstance(raw, dict):
        data = raw
    else:
        raise InvalidInputError("Envelope must be KeyEnvelope, dict, JSON str, or UTF-8 bytes")

    if not isinstance(data, dict):
        raise InvalidInputError("Envelope payload must be a JSON object")
    if set(data.keys()) != _ENVELOPE_FIELDS:
        raise InvalidInputError("Envelope object has missing or unexpected fields")

    version = data["v"]
    algorithm = data["alg"]
    if not is_exact_int(version) or version != ENVELOPE_VERSION:
        raise InvalidInputError("Unsupported envelope version")
    if algorithm != ENVELOPE_ALGORITHM:
        raise InvalidInputError("Unsupported envelope algorithm")

    grant_id = normalize_id(data["grant_id"], "grant_id")
    owner_id = normalize_id(data["owner_id"], "owner_id")
    recipient_id = normalize_id(data["recipient_id"], "recipient_id")
    recipient_key_id = normalize_id(data["recipient_key_id"], "recipient_key_id")
    expires_at = canonical_utc_iso(data["expires_at"])
    wrapped_ssk = b64_decode_strict(data["wrapped_ssk"], expected_length=RSA_CIPHERTEXT_SIZE)

    return KeyEnvelope(
        v=ENVELOPE_VERSION,
        alg=ENVELOPE_ALGORITHM,
        grant_id=grant_id,
        owner_id=owner_id,
        recipient_id=recipient_id,
        recipient_key_id=recipient_key_id,
        expires_at=expires_at,
        wrapped_ssk=wrapped_ssk,
    )


def make_envelope(
    ssk: bytes,
    public_key_ref: PublicKeyRef,
    grant_id: Any,
    owner_id: Any,
    recipient_id: Any,
    expires_at: datetime | str,
    *,
    now: datetime | None = None,
) -> KeyEnvelope:
    """Encrypt a 32-byte SSK for the recipient's active SHARING key using RSA-3072 OAEP."""
    if not isinstance(ssk, bytes) or len(ssk) != AES_KEY_SIZE:
        raise InvalidInputError("ssk must be 32 bytes")
    if not isinstance(public_key_ref, PublicKeyRef):
        raise InvalidInputError("public_key_ref must be a PublicKeyRef")
    if public_key_ref.purpose != KeyPurpose.SHARING.value:
        raise KeyMismatchError("Envelopes can only target a SHARING public key")
    if public_key_ref.status != KeyStatus.ACTIVE.value:
        raise RevokedError("Cannot create envelope for a retired public key")

    norm_grant_id = normalize_id(grant_id, "grant_id")
    norm_owner_id = normalize_id(owner_id, "owner_id")
    norm_recipient_id = normalize_id(recipient_id, "recipient_id")
    norm_key_user_id = normalize_id(public_key_ref.user_id, "public_key_ref.user_id")
    norm_key_id = normalize_id(public_key_ref.key_id, "public_key_ref.key_id")

    if norm_key_user_id != norm_recipient_id:
        raise KeyMismatchError("PublicKeyRef does not belong to target recipient")

    rsa_pub, _, computed_fp = parse_and_validate_public_pem(public_key_ref.public_pem)
    if (
        not isinstance(public_key_ref.fingerprint, str)
        or not public_key_ref.fingerprint.isascii()
        or not hmac.compare_digest(computed_fp, public_key_ref.fingerprint)
    ):
        raise IntegrityFailedError("PublicKeyRef PEM does not match recorded fingerprint")

    expires_iso = canonical_utc_iso(expires_at)
    expires_dt = parse_canonical_utc_iso(expires_iso)
    current_now = _current_utc(now)
    if expires_dt <= current_now:
        raise ExpiredError("Cannot issue an envelope that is already expired")

    label = build_envelope_label(
        norm_grant_id,
        norm_owner_id,
        norm_recipient_id,
        norm_key_id,
        expires_iso,
        version=ENVELOPE_VERSION,
        algorithm=ENVELOPE_ALGORITHM,
    )
    wrapped_ssk = rsa_oaep_encrypt(rsa_pub, ssk, label)
    return KeyEnvelope(
        v=ENVELOPE_VERSION,
        alg=ENVELOPE_ALGORITHM,
        grant_id=norm_grant_id,
        owner_id=norm_owner_id,
        recipient_id=norm_recipient_id,
        recipient_key_id=norm_key_id,
        expires_at=expires_iso,
        wrapped_ssk=wrapped_ssk,
    )


def open_envelope(
    envelope: KeyEnvelope | dict[str, Any] | str | bytes,
    private_key_handle: PrivateKeyHandle,
    expected_grant_id: Any,
    expected_recipient_id: Any,
    *,
    expected_owner_id: Any | None = None,
    expected_expires_at: datetime | str | None = None,
    expected_envelope_sha256: str | None = None,
    now: datetime | None = None,
) -> bytes:
    """Validate envelope schema and authoritative grant metadata, then OAEP-decrypt the SSK."""
    env = parse_envelope(envelope)

    if expected_envelope_sha256 is not None:
        if (
            not isinstance(expected_envelope_sha256, str)
            or not expected_envelope_sha256.isascii()
            or not hmac.compare_digest(env.sha256_digest(), expected_envelope_sha256.lower())
        ):
            raise IntegrityFailedError("Envelope digest does not match issued envelope")

    if not isinstance(private_key_handle, PrivateKeyHandle):
        raise InvalidInputError("private_key_handle must be a PrivateKeyHandle")
    private_key_handle._require_active(expected_purpose=KeyPurpose.SHARING)

    norm_expected_recipient = normalize_id(expected_recipient_id, "expected_recipient_id")
    if env.recipient_id != norm_expected_recipient or private_key_handle.user_id != norm_expected_recipient:
        raise ForbiddenError("Envelope recipient does not match authenticated actor")

    norm_expected_grant = normalize_id(expected_grant_id, "expected_grant_id")
    if env.grant_id != norm_expected_grant:
        raise KeyMismatchError("Envelope grant_id does not match expected grant")

    if env.recipient_key_id != private_key_handle.key_id:
        raise KeyMismatchError("Envelope recipient_key_id does not match unlocked private key")

    auth_owner = env.owner_id
    if expected_owner_id is not None:
        auth_owner = normalize_id(expected_owner_id, "expected_owner_id")
        if env.owner_id != auth_owner:
            raise KeyMismatchError("Envelope owner_id does not match expected owner")

    auth_expires = env.expires_at
    if expected_expires_at is not None:
        auth_expires = canonical_utc_iso(expected_expires_at)
        if env.expires_at != auth_expires:
            raise KeyMismatchError("Envelope expiry does not match authoritative grant expiry")

    current_now = _current_utc(now)
    if parse_canonical_utc_iso(auth_expires) <= current_now:
        raise ExpiredError("Envelope has expired")

    label = build_envelope_label(
        norm_expected_grant,
        auth_owner,
        norm_expected_recipient,
        private_key_handle.key_id,
        auth_expires,
        version=ENVELOPE_VERSION,
        algorithm=ENVELOPE_ALGORITHM,
    )
    return private_key_handle.decrypt_oaep_sha256(env.wrapped_ssk, label)


def open_and_rewrap_envelope(
    envelope: KeyEnvelope | dict[str, Any] | str | bytes,
    private_key_handle: PrivateKeyHandle,
    unlock_context: UnlockContext,
    expected_grant_id: Any,
    expected_recipient_id: Any,
    rewrap_aad: bytes,
    *,
    wrap_purpose: WrapPurpose | str = WrapPurpose.SHARE_KEY_RECIPIENT,
    expected_owner_id: Any | None = None,
    expected_expires_at: datetime | str | None = None,
    expected_envelope_sha256: str | None = None,
    now: datetime | None = None,
) -> WrappedBlob:
    """Open an envelope and immediately rewrap the 32-byte SSK under the recipient's MUK."""
    if not isinstance(unlock_context, UnlockContext):
        raise InvalidInputError("unlock_context must be an UnlockContext")
    ssk: bytes | None = None
    try:
        ssk = open_envelope(
            envelope,
            private_key_handle,
            expected_grant_id,
            expected_recipient_id,
            expected_owner_id=expected_owner_id,
            expected_expires_at=expected_expires_at,
            expected_envelope_sha256=expected_envelope_sha256,
            now=now,
        )
        return wrap_for_user(
            expected_recipient_id,
            wrap_purpose,
            ssk,
            unlock_context,
            rewrap_aad,
            required_scope=UnlockScope.KEY_WRAP,
        )
    finally:
        ssk = None


__all__ = [
    "build_envelope_label",
    "parse_envelope",
    "make_envelope",
    "open_envelope",
    "open_and_rewrap_envelope",
]
