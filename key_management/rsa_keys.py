"""Per-user, purpose-bound RSA-3072 keypair lifecycle, rotation, and unlocking."""

from __future__ import annotations

import hmac
import math
import uuid
from typing import Any

from django.contrib.auth import get_user_model
from django.db import IntegrityError as DbIntegrityError
from django.db import transaction
from django.utils import timezone

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .errors import (
    ConflictError,
    ForbiddenError,
    IntegrityFailedError,
    InvalidInputError,
    KeyMismatchError,
    KeyNotFoundError,
    LockedError,
    NotFoundError,
    RevokedError,
)
from .models import UserKeyPair
from .primitives import (
    RSA_ALGORITHM_NAME,
    RSA_KEY_BITS,
    RSA_PUBLIC_EXPONENT,
    compute_spki_fingerprint,
    parse_and_validate_public_pem,
    validate_rsa_private_key,
)
from .types import (
    KeyPurpose,
    KeyStatus,
    PrivateKeyHandle,
    PublicKeyRef,
    UnlockContext,
    UnlockScope,
    WrappedBlob,
    canonical_aad,
    canonical_utc_iso,
    normalize_id,
    normalize_purpose,
)
from .wrapping import unwrap_for_user, wrap_for_user

MAX_PRIVATE_PEM_BYTES = 32 * 1024
DEFAULT_HANDLE_TTL_SECONDS = 120.0


def _resolve_user(user_id: Any):
    norm_uid = normalize_id(user_id, "user_id")
    User = get_user_model()
    try:
        return User.objects.get(pk=norm_uid)
    except (User.DoesNotExist, ValueError, TypeError) as exc:
        raise NotFoundError("User not found") from exc


def _parse_uuid(value: Any, field_name: str = "key_id") -> uuid.UUID:
    if isinstance(value, uuid.UUID):
        return value
    if isinstance(value, str):
        try:
            return uuid.UUID(value)
        except ValueError as exc:
            raise InvalidInputError(f"Invalid UUID for {field_name}") from exc
    raise InvalidInputError(f"{field_name} must be a UUID or UUID string")


def _private_key_purpose_tag(purpose: KeyPurpose) -> str:
    return f"private-key:{purpose.value}"


def _private_key_aad(key_id: uuid.UUID | str, user_id: Any, purpose: KeyPurpose) -> bytes:
    return canonical_aad(
        "user-private-key-v1",
        key_id=str(key_id),
        user_id=normalize_id(user_id, "user_id"),
        purpose=purpose.value,
        key_algorithm=RSA_ALGORITHM_NAME,
    )


def _to_public_key_ref(record: UserKeyPair) -> PublicKeyRef:
    return PublicKeyRef(
        key_id=str(record.key_id),
        user_id=str(record.user_id),
        purpose=record.purpose,
        public_pem=record.public_key_pem,
        fingerprint=record.public_fingerprint,
        status=record.status,
        algorithm=record.key_algorithm,
        created_at=canonical_utc_iso(record.created_at) if record.created_at else None,
        retired_at=canonical_utc_iso(record.retired_at) if record.retired_at else None,
    )


def _persist_new_keypair(
    *,
    user,
    purpose: KeyPurpose,
    private_key: rsa.RSAPrivateKey,
    unlock_context: UnlockContext,
    rotate: bool,
) -> PublicKeyRef:
    public_pem, fingerprint = compute_spki_fingerprint(private_key.public_key())
    if UserKeyPair.objects.filter(public_fingerprint=fingerprint).exists():
        raise ConflictError("A keypair with this public fingerprint already exists")

    key_id = uuid.uuid4()
    pkcs8_der: bytes | None = None
    try:
        pkcs8_der = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        wrapped = wrap_for_user(
            user.pk,
            _private_key_purpose_tag(purpose),
            pkcs8_der,
            unlock_context,
            _private_key_aad(key_id, user.pk, purpose),
            required_scope=UnlockScope.KEY_MANAGE,
        )
    finally:
        pkcs8_der = None

    try:
        with transaction.atomic():
            active_qs = UserKeyPair.objects.select_for_update().filter(
                user=user,
                purpose=purpose.value,
                status=UserKeyPair.ACTIVE,
            )
            if active_qs.exists():
                if not rotate:
                    raise ConflictError(f"Active {purpose.value} keypair already exists")
                active_qs.update(status=UserKeyPair.RETIRED, retired_at=timezone.now())

            record = UserKeyPair.objects.create(
                key_id=key_id,
                user=user,
                purpose=purpose.value,
                key_algorithm=RSA_ALGORITHM_NAME,
                public_key_pem=public_pem,
                public_fingerprint=fingerprint,
                encrypted_private_key=wrapped.ciphertext_and_tag,
                wrap_nonce=wrapped.nonce,
                wrap_version=wrapped.version,
                wrap_algorithm=wrapped.algorithm,
                status=UserKeyPair.ACTIVE,
            )
    except DbIntegrityError as exc:
        raise ConflictError("Conflicting active or duplicate keypair state") from exc

    return _to_public_key_ref(record)


def generate_user_keypair(
    user_id: Any,
    purpose: KeyPurpose | str,
    unlock_context: UnlockContext,
    *,
    rotate: bool = True,
) -> PublicKeyRef:
    """Generate a new RSA-3072 keypair for user_id and purpose, wrapping the private key under MUK."""
    if not isinstance(unlock_context, UnlockContext):
        raise InvalidInputError("unlock_context must be an UnlockContext")
    norm_purpose = normalize_purpose(purpose)
    user = _resolve_user(user_id)
    unlock_context._require_muk(user.pk, UnlockScope.KEY_MANAGE)

    if not rotate and UserKeyPair.objects.filter(
        user=user, purpose=norm_purpose.value, status=UserKeyPair.ACTIVE
    ).exists():
        raise ConflictError(f"Active {norm_purpose.value} keypair already exists")

    private_key: rsa.RSAPrivateKey | None = None
    try:
        private_key = rsa.generate_private_key(
            public_exponent=RSA_PUBLIC_EXPONENT,
            key_size=RSA_KEY_BITS,
        )
        return _persist_new_keypair(
            user=user,
            purpose=norm_purpose,
            private_key=private_key,
            unlock_context=unlock_context,
            rotate=rotate,
        )
    finally:
        private_key = None


def import_user_keypair(
    user_id: Any,
    purpose: KeyPurpose | str,
    private_pem: bytes | str,
    password: bytes | str | None,
    unlock_context: UnlockContext,
    *,
    expected_public_pem: bytes | str | None = None,
    rotate: bool = True,
) -> PublicKeyRef:
    """Validate and import an RSA-3072 PKCS#8/PKCS#1 PEM private key, encrypted at rest under MUK."""
    if not isinstance(unlock_context, UnlockContext):
        raise InvalidInputError("unlock_context must be an UnlockContext")
    norm_purpose = normalize_purpose(purpose)
    user = _resolve_user(user_id)
    unlock_context._require_muk(user.pk, UnlockScope.KEY_MANAGE)

    pem_bytes: bytes | None = None
    pw_bytes: bytes | None = None
    private_key: rsa.RSAPrivateKey | None = None

    try:
        if isinstance(private_pem, str):
            pem_bytes = private_pem.encode("utf-8")
        elif isinstance(private_pem, bytes):
            pem_bytes = private_pem
        else:
            raise InvalidInputError("private_pem must be str or bytes")

        if not pem_bytes or len(pem_bytes) > MAX_PRIVATE_PEM_BYTES:
            raise InvalidInputError("private_pem is empty or exceeds maximum allowed size")

        if password is None:
            pw_bytes = None
        elif isinstance(password, str):
            if not password:
                raise InvalidInputError("Passphrase must not be empty; pass None for unencrypted PEM")
            pw_bytes = password.encode("utf-8")
        elif isinstance(password, bytes):
            if not password:
                raise InvalidInputError("Passphrase must not be empty; pass None for unencrypted PEM")
            pw_bytes = password
        else:
            raise InvalidInputError("password must be str, bytes, or None")

        try:
            loaded = serialization.load_pem_private_key(pem_bytes, password=pw_bytes)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise InvalidInputError("Invalid private key PEM or passphrase") from None

        private_key = validate_rsa_private_key(loaded)

        if expected_public_pem is not None:
            _, _, expected_fp = parse_and_validate_public_pem(expected_public_pem)
            _, actual_fp = compute_spki_fingerprint(private_key.public_key())
            if not hmac.compare_digest(actual_fp, expected_fp):
                raise KeyMismatchError("Imported private key does not match expected public key")

        return _persist_new_keypair(
            user=user,
            purpose=norm_purpose,
            private_key=private_key,
            unlock_context=unlock_context,
            rotate=rotate,
        )
    finally:
        pem_bytes = None
        pw_bytes = None
        private_key = None


def get_active_public_key(user_id: Any, purpose: KeyPurpose | str) -> PublicKeyRef:
    """Return the active PublicKeyRef for user_id and purpose."""
    norm_uid = normalize_id(user_id, "user_id")
    norm_purpose = normalize_purpose(purpose)
    try:
        record = UserKeyPair.objects.get(
            user_id=norm_uid,
            purpose=norm_purpose.value,
            status=UserKeyPair.ACTIVE,
        )
    except (UserKeyPair.DoesNotExist, ValueError, TypeError) as exc:
        raise KeyNotFoundError(f"No active {norm_purpose.value} keypair for user") from exc
    return _to_public_key_ref(record)


def get_public_key_by_id(
    key_id: Any,
    *,
    expected_user_id: Any | None = None,
    expected_purpose: KeyPurpose | str | None = None,
    allow_retired: bool = True,
) -> PublicKeyRef:
    """Retrieve a PublicKeyRef by key_id with optional actor, purpose, and status enforcement."""
    parsed_id = _parse_uuid(key_id, "key_id")
    try:
        record = UserKeyPair.objects.get(pk=parsed_id)
    except UserKeyPair.DoesNotExist as exc:
        raise KeyNotFoundError("Keypair not found") from exc

    if expected_user_id is not None and str(record.user_id) != normalize_id(expected_user_id, "user_id"):
        raise ForbiddenError("Keypair does not belong to target user")
    if expected_purpose is not None:
        norm_purpose = normalize_purpose(expected_purpose)
        if record.purpose != norm_purpose.value:
            raise KeyMismatchError("Keypair purpose mismatch")
    if not allow_retired and record.status != UserKeyPair.ACTIVE:
        raise RevokedError("Keypair has been retired")
    return _to_public_key_ref(record)


def list_user_public_keys(user_id: Any, purpose: KeyPurpose | str | None = None) -> list[PublicKeyRef]:
    """List active and retired PublicKeyRef records for a user."""
    norm_uid = normalize_id(user_id, "user_id")
    try:
        qs = UserKeyPair.objects.filter(user_id=norm_uid)
        if purpose is not None:
            norm_purpose = normalize_purpose(purpose)
            qs = qs.filter(purpose=norm_purpose.value)
        return [_to_public_key_ref(rec) for rec in qs]
    except (ValueError, TypeError) as exc:
        raise InvalidInputError("Invalid user identifier") from exc


def unlock_private_key(
    user_id: Any,
    key_id: Any,
    purpose: KeyPurpose | str,
    unlock_context: UnlockContext,
    *,
    allow_retired: bool | None = None,
    handle_ttl_seconds: float = DEFAULT_HANDLE_TTL_SECONDS,
) -> PrivateKeyHandle:
    """Unwrap an owner's RSA-3072 private key into a short-lived, purpose-bound PrivateKeyHandle."""
    if not isinstance(unlock_context, UnlockContext):
        raise InvalidInputError("unlock_context must be an UnlockContext")
    if isinstance(handle_ttl_seconds, bool) or not isinstance(handle_ttl_seconds, (int, float)):
        raise InvalidInputError("handle_ttl_seconds must be a positive number")
    ttl_val = float(handle_ttl_seconds)
    if not math.isfinite(ttl_val) or ttl_val <= 0 or ttl_val > UnlockContext.MAX_TTL_SECONDS:
        raise InvalidInputError(
            f"handle_ttl_seconds must be a finite number in (0, {UnlockContext.MAX_TTL_SECONDS}]"
        )

    norm_uid = normalize_id(user_id, "user_id")
    parsed_key_id = _parse_uuid(key_id, "key_id")
    norm_purpose = normalize_purpose(purpose)
    required_scope = UnlockScope.KEY_SIGN if norm_purpose == KeyPurpose.SIGNING else UnlockScope.KEY_SHARE_UNWRAP
    if norm_purpose == KeyPurpose.SIGNING:
        if allow_retired is True:
            raise RevokedError("Retired signing keys cannot be unlocked")
        effective_allow_retired = False
    else:
        effective_allow_retired = True if allow_retired is None else bool(allow_retired)

    unlock_context._require_muk(norm_uid, required_scope)

    try:
        record = UserKeyPair.objects.get(pk=parsed_key_id)
    except UserKeyPair.DoesNotExist as exc:
        raise KeyNotFoundError("Keypair not found") from exc

    if str(record.user_id) != norm_uid:
        raise ForbiddenError("Keypair does not belong to target user")
    if record.purpose != norm_purpose.value:
        raise KeyMismatchError("Keypair purpose mismatch")
    if record.status != UserKeyPair.ACTIVE and not effective_allow_retired:
        raise RevokedError("Retired keypair cannot be unlocked for this operation")

    wrapped = WrappedBlob(
        version=record.wrap_version,
        algorithm=record.wrap_algorithm,
        purpose=_private_key_purpose_tag(norm_purpose),
        nonce=bytes(record.wrap_nonce),
        ciphertext_and_tag=bytes(record.encrypted_private_key),
    )

    pkcs8_der: bytes | None = None
    try:
        pkcs8_der = unwrap_for_user(
            record.user_id,
            _private_key_purpose_tag(norm_purpose),
            wrapped,
            unlock_context,
            _private_key_aad(record.key_id, record.user_id, norm_purpose),
            required_scope=required_scope,
        )
        try:
            loaded = serialization.load_der_private_key(pkcs8_der, password=None)
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise IntegrityFailedError("Stored private key material is corrupted") from exc

        private_key = validate_rsa_private_key(loaded)
        canonical_pem, computed_fp = compute_spki_fingerprint(private_key.public_key())
        if not hmac.compare_digest(computed_fp, record.public_fingerprint):
            raise IntegrityFailedError("Unwrapped private key does not match stored public fingerprint")
    finally:
        pkcs8_der = None

    rem = unlock_context.remaining_ttl_seconds()
    if rem <= 0:
        raise LockedError("Unlock context has expired")
    ttl = min(ttl_val, rem)

    return PrivateKeyHandle(
        key_id=str(record.key_id),
        user_id=str(record.user_id),
        purpose=norm_purpose,
        public_fingerprint=record.public_fingerprint,
        public_pem=canonical_pem,
        private_key=private_key,
        ttl_seconds=ttl,
        clock=unlock_context._clock,
        algorithm=record.key_algorithm,
    )


def verify_signing_key_certificate(private_key_handle: PrivateKeyHandle, certificate: Any) -> str:
    """Verify an X.509 certificate matches an unlocked SIGNING PrivateKeyHandle."""
    if not isinstance(private_key_handle, PrivateKeyHandle):
        raise InvalidInputError("Expected a PrivateKeyHandle")
    return private_key_handle.verify_certificate_binding(certificate)


__all__ = [
    "generate_user_keypair",
    "import_user_keypair",
    "get_active_public_key",
    "get_public_key_by_id",
    "list_user_public_keys",
    "unlock_private_key",
    "verify_signing_key_certificate",
]
