"""Public cryptographic facade exported by Person 2 to P1, P3, and P4 backend services."""

from __future__ import annotations

from typing import Any

from .envelopes import (
    build_envelope_label,
    make_envelope,
    open_and_rewrap_envelope,
    open_envelope,
    parse_envelope,
)
from .errors import (
    ConflictError,
    CryptoError,
    ErrorCode,
    ExpiredError,
    ForbiddenError,
    IntegrityFailed,
    IntegrityFailedError,
    InvalidInput,
    InvalidInputError,
    KeyMismatchError,
    KeyNotFoundError,
    LockedError,
    NotFoundError,
    RevokedError,
    SignatureInvalidError,
    UnsupportedPdfError,
)
from .primitives import (
    AEAD_ALGORITHM,
    AEAD_VERSION,
    AES_KEY_SIZE,
    GCM_NONCE_SIZE,
    GCM_TAG_SIZE,
    RSA_CIPHERTEXT_SIZE,
    RSA_KEY_BITS,
    decrypt_aead,
    encrypt_aead,
    generate_share_key,
)
from .rsa_keys import (
    generate_user_keypair,
    get_active_public_key,
    get_public_key_by_id,
    import_user_keypair,
    list_user_public_keys,
    unlock_private_key,
    verify_signing_key_certificate,
)
from .types import (
    ENVELOPE_ALGORITHM,
    ENVELOPE_VERSION,
    AeadBlob,
    KeyEnvelope,
    KeyPurpose,
    KeyStatus,
    PrivateKeyHandle,
    PublicKeyRef,
    UnlockContext,
    UnlockScope,
    WrapPurpose,
    WrappedBlob,
    canonical_aad,
    canonical_utc_iso,
    is_exact_int,
    normalize_id,
)
from .wrapping import unwrap_for_user, wrap_for_user


def build_shared_document_aad(
    grant_id: Any,
    original_version_id: Any,
    shared_item_id: Any,
    recipient_id: Any,
    *,
    algorithm_version: int = AEAD_VERSION,
) -> bytes:
    """Canonical AAD for Assignment 2 shared-document AES-256-GCM encryption."""
    if not is_exact_int(algorithm_version) or algorithm_version != AEAD_VERSION:
        raise InvalidInputError("Unsupported algorithm_version")
    return canonical_aad(
        "shared-document-v1",
        grant_id=normalize_id(grant_id, "grant_id"),
        original_version_id=normalize_id(original_version_id, "original_version_id"),
        shared_item_id=normalize_id(shared_item_id, "shared_item_id"),
        recipient_id=normalize_id(recipient_id, "recipient_id"),
        algorithm_version=algorithm_version,
        algorithm=AEAD_ALGORITHM,
    )


def build_share_key_wrap_aad(grant_id: Any, user_id: Any, role: str) -> bytes:
    """Canonical AAD for wrapping a grant's 32-byte SSK under owner or recipient MUK."""
    if role not in ("owner", "recipient"):
        raise InvalidInputError("role must be 'owner' or 'recipient'")
    return canonical_aad(
        "share-key-wrap-v1",
        grant_id=normalize_id(grant_id, "grant_id"),
        user_id=normalize_id(user_id, "user_id"),
        role=role,
    )


__all__ = [
    # Frozen P2 -> P3/P4 logical service API
    "encrypt_aead",
    "decrypt_aead",
    "generate_share_key",
    "wrap_for_user",
    "unwrap_for_user",
    "get_active_public_key",
    "generate_user_keypair",
    "import_user_keypair",
    "unlock_private_key",
    "make_envelope",
    "open_envelope",
    # Extended helpers
    "open_and_rewrap_envelope",
    "parse_envelope",
    "build_envelope_label",
    "get_public_key_by_id",
    "list_user_public_keys",
    "verify_signing_key_certificate",
    "build_shared_document_aad",
    "build_share_key_wrap_aad",
    "canonical_aad",
    "canonical_utc_iso",
    # Constants
    "AEAD_VERSION",
    "AEAD_ALGORITHM",
    "AES_KEY_SIZE",
    "GCM_NONCE_SIZE",
    "GCM_TAG_SIZE",
    "RSA_KEY_BITS",
    "RSA_CIPHERTEXT_SIZE",
    "ENVELOPE_VERSION",
    "ENVELOPE_ALGORITHM",
    # Types & handles
    "UnlockContext",
    "UnlockScope",
    "KeyPurpose",
    "KeyStatus",
    "WrapPurpose",
    "AeadBlob",
    "WrappedBlob",
    "PublicKeyRef",
    "KeyEnvelope",
    "PrivateKeyHandle",
    # Shared error vocabulary
    "ErrorCode",
    "CryptoError",
    "ForbiddenError",
    "NotFoundError",
    "LockedError",
    "InvalidInputError",
    "KeyNotFoundError",
    "KeyMismatchError",
    "IntegrityFailedError",
    "ExpiredError",
    "RevokedError",
    "ConflictError",
    "UnsupportedPdfError",
    "SignatureInvalidError",
    "InvalidInput",
    "IntegrityFailed",
]
