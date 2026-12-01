"""Test-only in-memory crypto facade and synthetic X.509 certificate generator for P3/P4."""

from __future__ import annotations

import hmac
import math
import sys
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.conf import settings
from django.utils import timezone as dj_timezone

from .envelopes import make_envelope, open_and_rewrap_envelope, open_envelope, parse_envelope
from .errors import (
    ConflictError,
    ForbiddenError,
    InvalidInputError,
    KeyMismatchError,
    KeyNotFoundError,
    LockedError,
    RevokedError,
)
from .primitives import (
    RSA_ALGORITHM_NAME,
    RSA_KEY_BITS,
    RSA_PUBLIC_EXPONENT,
    compute_spki_fingerprint,
    decrypt_aead,
    encrypt_aead,
    generate_share_key,
    parse_and_validate_public_pem,
    validate_rsa_private_key,
)
from .rsa_keys import MAX_PRIVATE_PEM_BYTES
from .types import (
    KeyEnvelope,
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


def _assert_test_only() -> None:
    if (
        not getattr(settings, "DEBUG", False)
        and "test" not in sys.argv
        and not getattr(settings, "TESTING", False)
    ):
        raise RuntimeError("key_management.mocks is test-only and cannot run in production configuration")


def generate_synthetic_test_certificate(
    private_key_handle: PrivateKeyHandle,
    *,
    common_name: str = "FinSecure Synthetic Test Signer",
    valid_days: int = 30,
) -> x509.Certificate:
    """Create a synthetic self-signed X.509 certificate in memory bound to a SIGNING handle."""
    _assert_test_only()
    private_key = private_key_handle._require_active(expected_purpose=KeyPurpose.SIGNING)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key, hashes.SHA256())
    )


class InMemoryCryptoService:
    """In-memory implementation of the P2 crypto facade for isolated P3/P4 unit tests."""

    def __init__(self) -> None:
        _assert_test_only()
        self._muks: dict[str, bytes] = {}
        self._records: dict[str, dict[str, Any]] = {}

    def register_user_muk(self, user_id: Any, muk: bytes | None = None) -> bytes:
        uid = normalize_id(user_id, "user_id")
        secret = muk if muk is not None else generate_share_key()
        self._muks[uid] = secret
        return secret

    def make_unlock_context(
        self,
        user_id: Any,
        *,
        scopes=None,
        ttl_seconds: float = 300.0,
    ) -> UnlockContext:
        uid = normalize_id(user_id, "user_id")
        if uid not in self._muks:
            self.register_user_muk(uid)
        return UnlockContext.from_muk(uid, self._muks[uid], scopes=scopes, ttl_seconds=ttl_seconds)

    def generate_share_key(self) -> bytes:
        return generate_share_key()

    def encrypt_aead(self, key: bytes, plaintext: bytes, aad: bytes):
        return encrypt_aead(key, plaintext, aad)

    def decrypt_aead(self, key: bytes, blob, aad: bytes) -> bytes:
        return decrypt_aead(key, blob, aad)

    def wrap_for_user(
        self, user_id: Any, purpose, raw_key: bytes, unlock_context: UnlockContext, aad: bytes
    ) -> WrappedBlob:
        return wrap_for_user(user_id, purpose, raw_key, unlock_context, aad)

    def unwrap_for_user(
        self, user_id: Any, purpose, wrapped: WrappedBlob, unlock_context: UnlockContext, aad: bytes
    ) -> bytes:
        return unwrap_for_user(user_id, purpose, wrapped, unlock_context, aad)

    def _persist_keypair(
        self,
        *,
        uid: str,
        norm_purpose: KeyPurpose,
        private_key: rsa.RSAPrivateKey,
        unlock_context: UnlockContext,
        rotate: bool,
    ) -> PublicKeyRef:
        pem, fp = compute_spki_fingerprint(private_key.public_key())
        if any(rec["fingerprint"] == fp for rec in self._records.values()):
            raise ConflictError("A keypair with this public fingerprint already exists")

        retired_at = canonical_utc_iso(dj_timezone.now())
        for rec in self._records.values():
            if rec["user_id"] == uid and rec["purpose"] == norm_purpose.value and rec["status"] == KeyStatus.ACTIVE.value:
                if not rotate:
                    raise ConflictError(f"Active {norm_purpose.value} keypair already exists")
                rec["status"] = KeyStatus.RETIRED.value
                rec["retired_at"] = retired_at
                rec["ref"] = replace(rec["ref"], status=KeyStatus.RETIRED.value, retired_at=retired_at)

        key_id = str(uuid.uuid4())
        der = private_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        aad = canonical_aad(
            "user-private-key-v1",
            key_id=key_id,
            user_id=uid,
            purpose=norm_purpose.value,
            key_algorithm=RSA_ALGORITHM_NAME,
        )
        wrapped = wrap_for_user(
            uid,
            f"private-key:{norm_purpose.value}",
            der,
            unlock_context,
            aad,
            required_scope=UnlockScope.KEY_MANAGE,
        )
        ref = PublicKeyRef(
            key_id=key_id,
            user_id=uid,
            purpose=norm_purpose.value,
            public_pem=pem,
            fingerprint=fp,
            status=KeyStatus.ACTIVE.value,
            algorithm=RSA_ALGORITHM_NAME,
            created_at=canonical_utc_iso(dj_timezone.now()),
        )
        self._records[key_id] = {
            "ref": ref,
            "user_id": uid,
            "purpose": norm_purpose.value,
            "status": KeyStatus.ACTIVE.value,
            "wrapped": wrapped,
            "aad": aad,
            "fingerprint": fp,
            "public_pem": pem,
        }
        return ref

    def generate_user_keypair(
        self,
        user_id: Any,
        purpose: KeyPurpose | str,
        unlock_context: UnlockContext,
        *,
        rotate: bool = True,
    ) -> PublicKeyRef:
        if not isinstance(unlock_context, UnlockContext):
            raise InvalidInputError("unlock_context must be an UnlockContext")
        uid = normalize_id(user_id, "user_id")
        norm_purpose = normalize_purpose(purpose)
        unlock_context._require_muk(uid, UnlockScope.KEY_MANAGE)

        if not rotate and any(
            rec["user_id"] == uid and rec["purpose"] == norm_purpose.value and rec["status"] == KeyStatus.ACTIVE.value
            for rec in self._records.values()
        ):
            raise ConflictError(f"Active {norm_purpose.value} keypair already exists")

        priv = rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=RSA_KEY_BITS)
        return self._persist_keypair(
            uid=uid,
            norm_purpose=norm_purpose,
            private_key=priv,
            unlock_context=unlock_context,
            rotate=rotate,
        )

    def import_user_keypair(
        self,
        user_id: Any,
        purpose: KeyPurpose | str,
        private_pem: bytes | str,
        password: bytes | str | None,
        unlock_context: UnlockContext,
        *,
        expected_public_pem: bytes | str | None = None,
        rotate: bool = True,
    ) -> PublicKeyRef:
        if not isinstance(unlock_context, UnlockContext):
            raise InvalidInputError("unlock_context must be an UnlockContext")
        uid = normalize_id(user_id, "user_id")
        norm_purpose = normalize_purpose(purpose)
        unlock_context._require_muk(uid, UnlockScope.KEY_MANAGE)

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
        elif isinstance(password, (str, bytes)):
            if not password:
                raise InvalidInputError("Passphrase must not be empty; pass None for unencrypted PEM")
            pw_bytes = password.encode("utf-8") if isinstance(password, str) else password
        else:
            raise InvalidInputError("password must be str, bytes, or None")

        try:
            loaded = serialization.load_pem_private_key(pem_bytes, password=pw_bytes)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise InvalidInputError("Invalid private key PEM or passphrase") from None

        priv = validate_rsa_private_key(loaded)
        if expected_public_pem is not None:
            _, _, expected_fp = parse_and_validate_public_pem(expected_public_pem)
            _, actual_fp = compute_spki_fingerprint(priv.public_key())
            if not hmac.compare_digest(actual_fp, expected_fp):
                raise KeyMismatchError("Imported private key does not match expected public key")

        return self._persist_keypair(
            uid=uid,
            norm_purpose=norm_purpose,
            private_key=priv,
            unlock_context=unlock_context,
            rotate=rotate,
        )

    def get_active_public_key(self, user_id: Any, purpose: KeyPurpose | str) -> PublicKeyRef:
        uid = normalize_id(user_id, "user_id")
        norm_purpose = normalize_purpose(purpose)
        for rec in self._records.values():
            if rec["user_id"] == uid and rec["purpose"] == norm_purpose.value and rec["status"] == KeyStatus.ACTIVE.value:
                return rec["ref"]
        raise KeyNotFoundError(f"No active {norm_purpose.value} keypair for user")

    def get_public_key_by_id(
        self,
        key_id: Any,
        *,
        expected_user_id: Any | None = None,
        expected_purpose: KeyPurpose | str | None = None,
        allow_retired: bool = True,
    ) -> PublicKeyRef:
        if isinstance(key_id, uuid.UUID):
            kid = str(key_id)
        elif isinstance(key_id, str):
            try:
                kid = str(uuid.UUID(key_id))
            except ValueError as exc:
                raise InvalidInputError("Invalid UUID for key_id") from exc
        else:
            raise InvalidInputError("key_id must be a UUID or UUID string")

        rec = self._records.get(kid)
        if rec is None:
            raise KeyNotFoundError("Keypair not found")
        if expected_user_id is not None and rec["user_id"] != normalize_id(expected_user_id, "user_id"):
            raise ForbiddenError("Keypair does not belong to target user")
        if expected_purpose is not None:
            norm_purpose = normalize_purpose(expected_purpose)
            if rec["purpose"] != norm_purpose.value:
                raise KeyMismatchError("Keypair purpose mismatch")
        if not allow_retired and rec["status"] != KeyStatus.ACTIVE.value:
            raise RevokedError("Keypair has been retired")
        return rec["ref"]

    def list_user_public_keys(
        self, user_id: Any, purpose: KeyPurpose | str | None = None
    ) -> list[PublicKeyRef]:
        uid = normalize_id(user_id, "user_id")
        norm_purpose = normalize_purpose(purpose) if purpose is not None else None
        return [
            rec["ref"]
            for rec in self._records.values()
            if rec["user_id"] == uid and (norm_purpose is None or rec["purpose"] == norm_purpose.value)
        ]

    def unlock_private_key(
        self,
        user_id: Any,
        key_id: Any,
        purpose: KeyPurpose | str,
        unlock_context: UnlockContext,
        *,
        allow_retired: bool | None = None,
        handle_ttl_seconds: float = 120.0,
    ) -> PrivateKeyHandle:
        if not isinstance(unlock_context, UnlockContext):
            raise InvalidInputError("unlock_context must be an UnlockContext")
        if isinstance(handle_ttl_seconds, bool) or not isinstance(handle_ttl_seconds, (int, float)):
            raise InvalidInputError("handle_ttl_seconds must be a positive number")
        ttl_val = float(handle_ttl_seconds)
        if not math.isfinite(ttl_val) or ttl_val <= 0 or ttl_val > UnlockContext.MAX_TTL_SECONDS:
            raise InvalidInputError(
                f"handle_ttl_seconds must be a finite number in (0, {UnlockContext.MAX_TTL_SECONDS}]"
            )

        uid = normalize_id(user_id, "user_id")
        kid = normalize_id(key_id, "key_id")
        norm_purpose = normalize_purpose(purpose)
        req_scope = UnlockScope.KEY_SIGN if norm_purpose == KeyPurpose.SIGNING else UnlockScope.KEY_SHARE_UNWRAP
        if norm_purpose == KeyPurpose.SIGNING:
            if allow_retired is True:
                raise RevokedError("Retired signing keys cannot be unlocked")
            effective_allow = False
        else:
            effective_allow = True if allow_retired is None else bool(allow_retired)

        unlock_context._require_muk(uid, req_scope)

        rec = self._records.get(kid)
        if rec is None:
            raise KeyNotFoundError("Keypair not found")
        if rec["user_id"] != uid:
            raise ForbiddenError("Keypair does not belong to target user")
        if rec["purpose"] != norm_purpose.value:
            raise KeyMismatchError("Keypair purpose mismatch")
        if rec["status"] != KeyStatus.ACTIVE.value and not effective_allow:
            raise RevokedError("Retired keypair cannot be unlocked")

        der = unwrap_for_user(
            uid,
            f"private-key:{norm_purpose.value}",
            rec["wrapped"],
            unlock_context,
            rec["aad"],
            required_scope=req_scope,
        )
        priv = validate_rsa_private_key(serialization.load_der_private_key(der, password=None))
        _, fp = compute_spki_fingerprint(priv.public_key())
        if not hmac.compare_digest(fp, rec["fingerprint"]):
            raise KeyMismatchError("Fingerprint mismatch")
        rem = unlock_context.remaining_ttl_seconds()
        if rem <= 0:
            raise LockedError("Unlock context expired")
        return PrivateKeyHandle(
            key_id=kid,
            user_id=uid,
            purpose=norm_purpose,
            public_fingerprint=fp,
            public_pem=rec["public_pem"],
            private_key=priv,
            ttl_seconds=min(ttl_val, rem),
            clock=unlock_context._clock,
        )

    def verify_signing_key_certificate(self, private_key_handle: PrivateKeyHandle, certificate: Any) -> str:
        if not isinstance(private_key_handle, PrivateKeyHandle):
            raise InvalidInputError("Expected a PrivateKeyHandle")
        return private_key_handle.verify_certificate_binding(certificate)

    def parse_envelope(self, raw) -> KeyEnvelope:
        return parse_envelope(raw)

    def make_envelope(
        self, ssk, public_key_ref, grant_id, owner_id, recipient_id, expires_at, *, now=None
    ) -> KeyEnvelope:
        return make_envelope(ssk, public_key_ref, grant_id, owner_id, recipient_id, expires_at, now=now)

    def open_envelope(
        self, envelope, private_key_handle, expected_grant_id, expected_recipient_id, **kwargs
    ) -> bytes:
        return open_envelope(envelope, private_key_handle, expected_grant_id, expected_recipient_id, **kwargs)

    def open_and_rewrap_envelope(
        self,
        envelope,
        private_key_handle,
        unlock_context,
        expected_grant_id,
        expected_recipient_id,
        rewrap_aad,
        **kwargs,
    ) -> WrappedBlob:
        return open_and_rewrap_envelope(
            envelope,
            private_key_handle,
            unlock_context,
            expected_grant_id,
            expected_recipient_id,
            rewrap_aad,
            **kwargs,
        )


__all__ = [
    "InMemoryCryptoService",
    "generate_synthetic_test_certificate",
]
