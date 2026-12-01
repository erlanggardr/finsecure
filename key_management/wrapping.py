"""MUK-backed authenticated wrapping and unwrapping for SSKs and private keys."""

from __future__ import annotations

import hashlib
from typing import Any

from .errors import InvalidInputError, KeyMismatchError
from .primitives import AEAD_ALGORITHM, AEAD_VERSION, decrypt_aead, encrypt_aead
from .types import (
    UnlockContext,
    UnlockScope,
    WrapPurpose,
    WrappedBlob,
    canonical_aad,
    normalize_id,
    normalize_wrap_purpose,
)

MIN_WRAPPED_KEY_BYTES = 16
MAX_WRAPPED_KEY_BYTES = 16384
MAX_CALLER_AAD_BYTES = 16384


def build_wrap_aad(user_id: Any, purpose: str, caller_aad: bytes) -> bytes:
    """Bind MUK key wrapping to domain context, user, purpose, algorithm version, and caller AAD."""
    if not isinstance(caller_aad, bytes):
        raise InvalidInputError("AAD must be bytes")
    if len(caller_aad) > MAX_CALLER_AAD_BYTES:
        raise InvalidInputError("AAD exceeds maximum size")
    norm_uid = normalize_id(user_id, "user_id")
    norm_purpose = normalize_wrap_purpose(purpose)
    return canonical_aad(
        "user-key-wrap-v1",
        user_id=norm_uid,
        purpose=norm_purpose,
        wrap_version=AEAD_VERSION,
        algorithm=AEAD_ALGORITHM,
        caller_aad_len=len(caller_aad),
        caller_aad_sha256=hashlib.sha256(caller_aad).hexdigest(),
    )


def wrap_for_user(
    user_id: Any,
    purpose: WrapPurpose | str,
    raw_key: bytes,
    unlock_context: UnlockContext,
    aad: bytes,
    *,
    required_scope: UnlockScope = UnlockScope.KEY_WRAP,
) -> WrappedBlob:
    """Wrap key material (e.g. 32-byte SSK or PKCS#8 private key DER) under the user's transient MUK."""
    if not isinstance(unlock_context, UnlockContext):
        raise InvalidInputError("unlock_context must be an UnlockContext")
    norm_purpose = normalize_wrap_purpose(purpose)
    if not isinstance(raw_key, bytes):
        raise InvalidInputError("raw_key must be bytes")
    if not (MIN_WRAPPED_KEY_BYTES <= len(raw_key) <= MAX_WRAPPED_KEY_BYTES):
        raise InvalidInputError("raw_key length is out of allowed bounds")

    wrap_aad = build_wrap_aad(user_id, norm_purpose, aad)
    muk = unlock_context._require_muk(user_id, required_scope)
    try:
        blob = encrypt_aead(muk, raw_key, wrap_aad)
        return WrappedBlob(
            version=blob.version,
            algorithm=blob.algorithm,
            purpose=norm_purpose,
            nonce=blob.nonce,
            ciphertext_and_tag=blob.ciphertext_and_tag,
        )
    finally:
        del muk


def unwrap_for_user(
    user_id: Any,
    purpose: WrapPurpose | str,
    wrapped: WrappedBlob,
    unlock_context: UnlockContext,
    aad: bytes,
    *,
    required_scope: UnlockScope = UnlockScope.KEY_WRAP,
) -> bytes:
    """Authenticate and unwrap key material using the user's transient MUK."""
    if not isinstance(unlock_context, UnlockContext):
        raise InvalidInputError("unlock_context must be an UnlockContext")
    if not isinstance(wrapped, WrappedBlob):
        raise InvalidInputError("wrapped must be a WrappedBlob")
    norm_purpose = normalize_wrap_purpose(purpose)
    if wrapped.purpose != norm_purpose:
        raise KeyMismatchError("Wrapped key purpose mismatch")

    wrap_aad = build_wrap_aad(user_id, norm_purpose, aad)
    muk = unlock_context._require_muk(user_id, required_scope)
    try:
        return decrypt_aead(muk, wrapped.to_aead_blob(), wrap_aad)
    finally:
        del muk


__all__ = [
    "MIN_WRAPPED_KEY_BYTES",
    "MAX_WRAPPED_KEY_BYTES",
    "MAX_CALLER_AAD_BYTES",
    "build_wrap_aad",
    "wrap_for_user",
    "unwrap_for_user",
]
