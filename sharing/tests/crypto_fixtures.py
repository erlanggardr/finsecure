"""Test-only cryptographic fixtures mirroring Person 2's key_management contract.

Uses real AES-256-GCM and RSA-3072 OAEP (SHA-256 / MGF1-SHA-256) from
pycryptodome so unit and security tests validate authentic ciphertext, tags,
AAD binding, and envelope verification while developing independently of P2.
This module lives exclusively under sharing/tests/ and is never imported by
production code.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from sharing.errors import (
    ExpiredError,
    ForbiddenError,
    IntegrityFailedError,
    InvalidInputError,
    KeyMismatchError,
    KeyNotFoundError,
    LockedError,
    RevokedError,
)
from sharing.types import (
    canonical_utc_iso,
    normalize_id,
    parse_utc_datetime,
)

AEAD_VERSION = 1
AEAD_ALGORITHM = "AES-256-GCM"
GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16
RSA_KEY_BITS = 3072
RSA_CIPHERTEXT_SIZE = RSA_KEY_BITS // 8  # 384 bytes
ENVELOPE_VERSION = 1
ENVELOPE_ALGORITHM = "RSA-OAEP-3072-SHA256"
MAX_ENVELOPE_JSON_BYTES = 8192

# Cached RSA-3072 test keys to keep test runs fast while preserving real 3072-bit OAEP.
_CACHED_RSA_KEYS: list[RSA.RsaKey] = []


def _next_test_rsa_key() -> RSA.RsaKey:
    return RSA.generate(RSA_KEY_BITS)


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_decode_strict(value: str, expected_length: int | None = None) -> bytes:
    if not isinstance(value, str) or not value.isascii() or any(ch.isspace() for ch in value):
        raise InvalidInputError("Invalid base64 value")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InvalidInputError("Malformed base64") from exc
    if base64.b64encode(raw).decode("ascii") != value:
        raise InvalidInputError("Non-canonical base64")
    if expected_length is not None and len(raw) != expected_length:
        raise InvalidInputError("Unexpected base64 decoded length")
    return raw


@dataclass(frozen=True)
class TestAeadBlob:
    version: int
    algorithm: str
    nonce: bytes
    ciphertext_and_tag: bytes


@dataclass(frozen=True)
class TestWrappedBlob:
    version: int
    algorithm: str
    purpose: str
    nonce: bytes
    ciphertext_and_tag: bytes

    def to_aead_blob(self) -> TestAeadBlob:
        return TestAeadBlob(
            version=self.version,
            algorithm=self.algorithm,
            nonce=self.nonce,
            ciphertext_and_tag=self.ciphertext_and_tag,
        )

    def to_json(self) -> str:
        return _canonical_json_bytes(
            {
                "version": self.version,
                "algorithm": self.algorithm,
                "purpose": self.purpose,
                "nonce": _b64_encode(self.nonce),
                "ciphertext_and_tag": _b64_encode(self.ciphertext_and_tag),
            }
        ).decode("utf-8")

    @classmethod
    def from_json(cls, raw: str | bytes) -> "TestWrappedBlob":
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        data = json.loads(text)
        return cls(
            version=data["version"],
            algorithm=data["algorithm"],
            purpose=data["purpose"],
            nonce=_b64_decode_strict(data["nonce"], expected_length=GCM_NONCE_SIZE),
            ciphertext_and_tag=_b64_decode_strict(data["ciphertext_and_tag"]),
        )


@dataclass(frozen=True)
class TestPublicKeyRef:
    key_id: str
    user_id: str
    purpose: str
    public_pem: str
    fingerprint: str
    status: str


@dataclass(frozen=True)
class TestKeyEnvelope:
    v: int
    alg: str
    grant_id: str
    owner_id: str
    recipient_id: str
    recipient_key_id: str
    expires_at: str
    wrapped_ssk: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "alg": self.alg,
            "grant_id": self.grant_id,
            "owner_id": self.owner_id,
            "recipient_id": self.recipient_id,
            "recipient_key_id": self.recipient_key_id,
            "expires_at": self.expires_at,
            "wrapped_ssk": _b64_encode(self.wrapped_ssk),
        }

    def to_json(self) -> str:
        return _canonical_json_bytes(self.to_dict()).decode("utf-8")

    def sha256_digest(self) -> str:
        return hashlib.sha256(_canonical_json_bytes(self.to_dict())).hexdigest()


class TestUnlockContext:
    """In-memory test UnlockContext matching P2's actor/scope/TTL contract."""

    def __init__(
        self,
        user_id: Any,
        muk: bytes,
        *,
        scopes: Iterable[str] = ("key_wrap", "key_manage", "key_share_unwrap"),
        ttl_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.user_id = normalize_id(user_id, "user_id")
        self._muk: bytes | None = muk
        self.scopes = frozenset(scopes)
        self._clock = clock
        self._expires_at = clock() + ttl_seconds
        self._closed = False

    def close(self) -> None:
        self._closed = True
        self._muk = None

    def __enter__(self) -> "TestUnlockContext":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _require_muk(self, expected_user_id: Any, required_scope: Any) -> bytes:
        if self._closed or self._muk is None:
            raise LockedError("Unlock context is closed")
        if self._clock() >= self._expires_at:
            self.close()
            raise LockedError("Unlock context has expired")
        if self.user_id != normalize_id(expected_user_id, "user_id"):
            raise ForbiddenError("Unlock context does not match target user")
        scope_val = required_scope.value if hasattr(required_scope, "value") else str(required_scope)
        if scope_val not in self.scopes:
            raise ForbiddenError(f"Unlock context lacks required scope: {scope_val}")
        return self._muk


class TestPrivateKeyHandle:
    """In-memory test RSA-3072 handle matching P2's PrivateKeyHandle."""

    def __init__(self, key_id: str, user_id: str, purpose: str, rsa_key: RSA.RsaKey):
        self.key_id = key_id
        self.user_id = user_id
        self.purpose = purpose
        self._rsa_key: RSA.RsaKey | None = rsa_key
        self._closed = False

    def close(self) -> None:
        self._closed = True
        self._rsa_key = None

    def __enter__(self) -> "TestPrivateKeyHandle":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def decrypt_oaep_sha256(self, ciphertext: bytes, label: bytes) -> bytes:
        if self._closed or self._rsa_key is None:
            raise LockedError("Private key handle is closed")
        cipher = PKCS1_OAEP.new(self._rsa_key, hashAlgo=SHA256, label=label)
        try:
            return cipher.decrypt(ciphertext)
        except ValueError as exc:
            raise IntegrityFailedError("RSA-OAEP decryption failed") from exc


class TestCryptoBackend:
    """Real AES-256-GCM + RSA-3072 OAEP backend matching key_management.services."""

    def __init__(self) -> None:
        self._keys: dict[str, dict[str, Any]] = {}

    def provision_user_keypair(
        self,
        user_id: Any,
        purpose: str = "SHARING",
        unlock_context: TestUnlockContext | None = None,
        *,
        rsa_key: RSA.RsaKey | None = None,
        rotate: bool = True,
    ) -> TestPublicKeyRef:
        uid = normalize_id(user_id, "user_id")
        if unlock_context is not None:
            muk = unlock_context._require_muk(uid, "key_manage")
        else:
            muk = None

        if rotate:
            for rec in self._keys.values():
                if rec["user_id"] == uid and rec["purpose"] == purpose and rec["status"] == "ACTIVE":
                    rec["status"] = "RETIRED"

        key = rsa_key or _next_test_rsa_key()
        pub_der = key.public_key().export_key(format="DER")
        pub_pem = key.public_key().export_key(format="PEM").decode("ascii")
        fp = hashlib.sha256(pub_der).hexdigest()
        key_id = str(uuid.uuid4())

        priv_der = key.export_key(format="DER", pkcs=8)
        wrapped_priv = None
        if muk is not None:
            aad = self._canonical_aad("private-key-wrap-v1", key_id=key_id, user_id=uid, purpose=purpose)
            wrapped_priv = self.encrypt_aead(muk, priv_der, aad)

        self._keys[key_id] = {
            "key_id": key_id,
            "user_id": uid,
            "purpose": purpose,
            "public_pem": pub_pem,
            "fingerprint": fp,
            "status": "ACTIVE",
            "wrapped_priv": wrapped_priv,
            "raw_key": None if wrapped_priv is not None else key,
        }
        return TestPublicKeyRef(
            key_id=key_id,
            user_id=uid,
            purpose=purpose,
            public_pem=pub_pem,
            fingerprint=fp,
            status="ACTIVE",
        )

    def retire_key(self, key_id: str) -> None:
        self._keys[key_id]["status"] = "RETIRED"

    @staticmethod
    def _canonical_aad(context: str, **fields: Any) -> bytes:
        payload: dict[str, Any] = {"context": context}
        payload.update(fields)
        return _canonical_json_bytes(payload)

    def build_shared_document_aad(
        self,
        grant_id: Any,
        original_version_id: Any,
        shared_item_id: Any,
        recipient_id: Any,
        *,
        algorithm_version: int = AEAD_VERSION,
    ) -> bytes:
        return self._canonical_aad(
            "shared-document-v1",
            grant_id=normalize_id(grant_id, "grant_id"),
            original_version_id=normalize_id(original_version_id, "original_version_id"),
            shared_item_id=normalize_id(shared_item_id, "shared_item_id"),
            recipient_id=normalize_id(recipient_id, "recipient_id"),
            algorithm_version=algorithm_version,
            algorithm=AEAD_ALGORITHM,
        )

    def build_share_key_wrap_aad(self, grant_id: Any, user_id: Any, role: str) -> bytes:
        if role not in ("owner", "recipient"):
            raise InvalidInputError("role must be 'owner' or 'recipient'")
        return self._canonical_aad(
            "share-key-wrap-v1",
            grant_id=normalize_id(grant_id, "grant_id"),
            user_id=normalize_id(user_id, "user_id"),
            role=role,
        )

    def _build_wrap_aad(self, user_id: Any, purpose: str, caller_aad: bytes) -> bytes:
        return self._canonical_aad(
            "user-key-wrap-v1",
            user_id=normalize_id(user_id, "user_id"),
            purpose=purpose,
            wrap_version=AEAD_VERSION,
            algorithm=AEAD_ALGORITHM,
            caller_aad_len=len(caller_aad),
            caller_aad_sha256=hashlib.sha256(caller_aad).hexdigest(),
        )

    @staticmethod
    def _envelope_label(
        grant_id: str,
        owner_id: str,
        recipient_id: str,
        recipient_key_id: str,
        expires_at_iso: str,
    ) -> bytes:
        return _canonical_json_bytes(
            {
                "context": "finsecure-key-envelope-v1",
                "v": ENVELOPE_VERSION,
                "alg": ENVELOPE_ALGORITHM,
                "grant_id": grant_id,
                "owner_id": owner_id,
                "recipient_id": recipient_id,
                "recipient_key_id": recipient_key_id,
                "expires_at": expires_at_iso,
            }
        )

    def generate_share_key(self) -> bytes:
        return secrets.token_bytes(32)

    def encrypt_aead(self, key: bytes, plaintext: bytes, aad: bytes) -> TestAeadBlob:
        nonce = secrets.token_bytes(GCM_NONCE_SIZE)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        ct, tag = cipher.encrypt_and_digest(plaintext)
        return TestAeadBlob(
            version=AEAD_VERSION,
            algorithm=AEAD_ALGORITHM,
            nonce=nonce,
            ciphertext_and_tag=ct + tag,
        )

    def decrypt_aead(self, key: bytes, blob: TestAeadBlob, aad: bytes) -> bytes:
        if blob.version != AEAD_VERSION or blob.algorithm != AEAD_ALGORITHM:
            raise InvalidInputError("Unsupported AEAD parameters")
        if len(blob.nonce) != GCM_NONCE_SIZE or len(blob.ciphertext_and_tag) < GCM_TAG_SIZE:
            raise IntegrityFailedError("Malformed AEAD blob")
        ct = blob.ciphertext_and_tag[:-GCM_TAG_SIZE]
        tag = blob.ciphertext_and_tag[-GCM_TAG_SIZE:]
        cipher = AES.new(key, AES.MODE_GCM, nonce=blob.nonce)
        cipher.update(aad)
        try:
            return cipher.decrypt_and_verify(ct, tag)
        except ValueError as exc:
            raise IntegrityFailedError("AEAD authentication failed") from exc

    def wrap_for_user(
        self,
        user_id: Any,
        purpose: str,
        raw_key: bytes,
        unlock_context: TestUnlockContext,
        aad: bytes,
    ) -> TestWrappedBlob:
        if not isinstance(unlock_context, TestUnlockContext):
            raise InvalidInputError("Invalid unlock_context")
        muk = unlock_context._require_muk(user_id, "key_wrap")
        blob = self.encrypt_aead(muk, raw_key, self._build_wrap_aad(user_id, purpose, aad))
        return TestWrappedBlob(
            version=blob.version,
            algorithm=blob.algorithm,
            purpose=purpose,
            nonce=blob.nonce,
            ciphertext_and_tag=blob.ciphertext_and_tag,
        )

    def unwrap_for_user(
        self,
        user_id: Any,
        purpose: str,
        wrapped: TestWrappedBlob,
        unlock_context: TestUnlockContext,
        aad: bytes,
    ) -> bytes:
        if not isinstance(unlock_context, TestUnlockContext):
            raise InvalidInputError("Invalid unlock_context")
        if wrapped.purpose != purpose:
            raise KeyMismatchError("Wrapped key purpose mismatch")
        muk = unlock_context._require_muk(user_id, "key_wrap")
        return self.decrypt_aead(muk, wrapped.to_aead_blob(), self._build_wrap_aad(user_id, purpose, aad))

    def get_active_public_key(self, user_id: Any, purpose: str) -> TestPublicKeyRef:
        uid = normalize_id(user_id, "user_id")
        for rec in self._keys.values():
            if rec["user_id"] == uid and rec["purpose"] == purpose and rec["status"] == "ACTIVE":
                return TestPublicKeyRef(
                    key_id=rec["key_id"],
                    user_id=rec["user_id"],
                    purpose=rec["purpose"],
                    public_pem=rec["public_pem"],
                    fingerprint=rec["fingerprint"],
                    status=rec["status"],
                )
        raise KeyNotFoundError("No active public key found")

    def get_public_key_by_id(
        self,
        key_id: Any,
        *,
        expected_user_id: Any | None = None,
        expected_purpose: str | None = None,
        allow_retired: bool = True,
    ) -> TestPublicKeyRef:
        kid = normalize_id(key_id, "key_id")
        rec = self._keys.get(kid)
        if rec is None:
            raise KeyNotFoundError("Public key not found")
        if expected_user_id is not None and rec["user_id"] != normalize_id(expected_user_id, "expected_user_id"):
            raise KeyMismatchError("Public key owner mismatch")
        if expected_purpose is not None and rec["purpose"] != expected_purpose:
            raise KeyMismatchError("Public key purpose mismatch")
        if not allow_retired and rec["status"] != "ACTIVE":
            raise RevokedError("Public key is retired")
        return TestPublicKeyRef(
            key_id=rec["key_id"],
            user_id=rec["user_id"],
            purpose=rec["purpose"],
            public_pem=rec["public_pem"],
            fingerprint=rec["fingerprint"],
            status=rec["status"],
        )

    def unlock_private_key(
        self,
        user_id: Any,
        key_id: Any,
        purpose: str,
        unlock_context: TestUnlockContext,
        *,
        allow_retired: bool | None = None,
    ) -> TestPrivateKeyHandle:
        uid = normalize_id(user_id, "user_id")
        kid = normalize_id(key_id, "key_id")
        if not isinstance(unlock_context, TestUnlockContext):
            raise InvalidInputError("Invalid unlock_context")
        scope = "key_share_unwrap" if purpose == "SHARING" else "key_sign"
        muk = unlock_context._require_muk(uid, scope)
        rec = self._keys.get(kid)
        if rec is None:
            raise KeyNotFoundError("Private key not found")
        if rec["user_id"] != uid:
            raise ForbiddenError("Private key does not belong to actor")
        if rec["purpose"] != purpose:
            raise KeyMismatchError("Private key purpose mismatch")
        effective_allow_retired = True if allow_retired is None and purpose == "SHARING" else bool(allow_retired)
        if not effective_allow_retired and rec["status"] != "ACTIVE":
            raise RevokedError("Private key is retired")
        if rec["wrapped_priv"] is not None:
            aad = self._canonical_aad("private-key-wrap-v1", key_id=kid, user_id=uid, purpose=purpose)
            priv_der = self.decrypt_aead(muk, rec["wrapped_priv"], aad)
            rsa_key = RSA.import_key(priv_der)
        else:
            rsa_key = rec["raw_key"]
        return TestPrivateKeyHandle(kid, uid, purpose, rsa_key)

    def make_envelope(
        self,
        ssk: bytes,
        public_key_ref: TestPublicKeyRef,
        grant_id: Any,
        owner_id: Any,
        recipient_id: Any,
        expires_at: datetime | str,
        *,
        now: datetime | None = None,
    ) -> TestKeyEnvelope:
        if len(ssk) != 32:
            raise InvalidInputError("ssk must be 32 bytes")
        if public_key_ref.purpose != "SHARING":
            raise KeyMismatchError("Envelope target key must be SHARING")
        if public_key_ref.status != "ACTIVE":
            raise RevokedError("Cannot create envelope for retired key")
        g_id = normalize_id(grant_id, "grant_id")
        o_id = normalize_id(owner_id, "owner_id")
        r_id = normalize_id(recipient_id, "recipient_id")
        k_id = normalize_id(public_key_ref.key_id, "recipient_key_id")
        if normalize_id(public_key_ref.user_id, "user_id") != r_id:
            raise KeyMismatchError("Public key does not belong to recipient")
        exp_iso = canonical_utc_iso(expires_at)
        current_now = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
        if parse_utc_datetime(exp_iso) <= current_now:
            raise ExpiredError("Cannot issue expired envelope")
        pub_key = RSA.import_key(public_key_ref.public_pem)
        label = self._envelope_label(g_id, o_id, r_id, k_id, exp_iso)
        wrapped_ssk = PKCS1_OAEP.new(pub_key, hashAlgo=SHA256, label=label).encrypt(ssk)
        return TestKeyEnvelope(
            v=ENVELOPE_VERSION,
            alg=ENVELOPE_ALGORITHM,
            grant_id=g_id,
            owner_id=o_id,
            recipient_id=r_id,
            recipient_key_id=k_id,
            expires_at=exp_iso,
            wrapped_ssk=wrapped_ssk,
        )

    def parse_envelope(self, raw: Any) -> TestKeyEnvelope:
        if isinstance(raw, TestKeyEnvelope):
            if raw.v != ENVELOPE_VERSION or raw.alg != ENVELOPE_ALGORITHM:
                raise InvalidInputError("Unsupported envelope version or algorithm")
            if len(raw.wrapped_ssk) != RSA_CIPHERTEXT_SIZE:
                raise InvalidInputError("Invalid wrapped_ssk length")
            canonical_utc_iso(raw.expires_at)
            return raw
        if isinstance(raw, bytes):
            if len(raw) > MAX_ENVELOPE_JSON_BYTES:
                raise InvalidInputError("Envelope exceeds maximum size")
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise InvalidInputError("Invalid envelope JSON") from exc
        elif isinstance(raw, str):
            if len(raw.encode("utf-8")) > MAX_ENVELOPE_JSON_BYTES:
                raise InvalidInputError("Envelope exceeds maximum size")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise InvalidInputError("Invalid envelope JSON") from exc
        elif isinstance(raw, dict):
            data = raw
        else:
            raise InvalidInputError("Unsupported envelope input type")

        expected_fields = {
            "v",
            "alg",
            "grant_id",
            "owner_id",
            "recipient_id",
            "recipient_key_id",
            "expires_at",
            "wrapped_ssk",
        }
        if not isinstance(data, dict) or set(data.keys()) != expected_fields:
            raise InvalidInputError("Envelope schema mismatch")
        if data["v"] != ENVELOPE_VERSION or data["alg"] != ENVELOPE_ALGORITHM:
            raise InvalidInputError("Unsupported envelope version or algorithm")
        return TestKeyEnvelope(
            v=ENVELOPE_VERSION,
            alg=ENVELOPE_ALGORITHM,
            grant_id=normalize_id(data["grant_id"], "grant_id"),
            owner_id=normalize_id(data["owner_id"], "owner_id"),
            recipient_id=normalize_id(data["recipient_id"], "recipient_id"),
            recipient_key_id=normalize_id(data["recipient_key_id"], "recipient_key_id"),
            expires_at=canonical_utc_iso(data["expires_at"]),
            wrapped_ssk=_b64_decode_strict(data["wrapped_ssk"], expected_length=RSA_CIPHERTEXT_SIZE),
        )

    def open_envelope(
        self,
        envelope: Any,
        private_key_handle: TestPrivateKeyHandle,
        expected_grant_id: Any,
        expected_recipient_id: Any,
        *,
        expected_owner_id: Any | None = None,
        expected_expires_at: datetime | str | None = None,
        expected_envelope_sha256: str | None = None,
        now: datetime | None = None,
    ) -> bytes:
        env = self.parse_envelope(envelope)
        if expected_envelope_sha256 is not None:
            if not hmac.compare_digest(env.sha256_digest(), expected_envelope_sha256.lower()):
                raise IntegrityFailedError("Envelope digest mismatch")
        if private_key_handle.purpose != "SHARING":
            raise KeyMismatchError("Private key handle must have SHARING purpose")
        exp_rec = normalize_id(expected_recipient_id, "expected_recipient_id")
        if env.recipient_id != exp_rec or private_key_handle.user_id != exp_rec:
            raise ForbiddenError("Envelope recipient mismatch")
        exp_grant = normalize_id(expected_grant_id, "expected_grant_id")
        if env.grant_id != exp_grant:
            raise KeyMismatchError("Envelope grant_id mismatch")
        if env.recipient_key_id != private_key_handle.key_id:
            raise KeyMismatchError("Envelope key_id mismatch")
        auth_owner = env.owner_id
        if expected_owner_id is not None:
            auth_owner = normalize_id(expected_owner_id, "expected_owner_id")
            if env.owner_id != auth_owner:
                raise KeyMismatchError("Envelope owner_id mismatch")
        auth_exp = env.expires_at
        if expected_expires_at is not None:
            auth_exp = canonical_utc_iso(expected_expires_at)
            if env.expires_at != auth_exp:
                raise KeyMismatchError("Envelope expiry mismatch")
        current_now = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
        if parse_utc_datetime(auth_exp) <= current_now:
            raise ExpiredError("Envelope expired")
        label = self._envelope_label(exp_grant, auth_owner, exp_rec, private_key_handle.key_id, auth_exp)
        return private_key_handle.decrypt_oaep_sha256(env.wrapped_ssk, label)

    def parse_wrapped_blob(self, raw: str | bytes) -> TestWrappedBlob:
        return TestWrappedBlob.from_json(raw)

    def make_aead_blob(
        self,
        *,
        version: int,
        algorithm: str,
        nonce: bytes,
        ciphertext_and_tag: bytes,
    ) -> TestAeadBlob:
        return TestAeadBlob(
            version=version,
            algorithm=algorithm,
            nonce=nonce,
            ciphertext_and_tag=ciphertext_and_tag,
        )


def make_synthetic_pdf(label: str = "FinSecure Synthetic Payslip") -> bytes:
    """Create a parseable PDF with uncompressed text for sharing and signing tests."""
    from io import BytesIO

    from reportlab.pdfgen.canvas import Canvas

    stream = BytesIO()
    canvas = Canvas(stream, pageCompression=0)
    canvas.drawString(100, 750, label)
    canvas.save()
    return stream.getvalue()


def make_synthetic_signed_pdf(base_pdf: bytes, field_name: str = "Sig_Test_1") -> tuple[bytes, bytes]:
    """Append an incremental PDF signature revision with real SHA-256 ByteRange digest.

    Returns (signed_pdf_bytes, expected_covered_sha256_digest) so tests can
    verify byte-exact roundtrips and tamper detection.
    """
    prefix = base_pdf + (
        f"\n2 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached "
        f"/T ({field_name}) /ByteRange [0 {len(base_pdf)} "
    ).encode("ascii")
    # Build deterministic embedded hex signature covering base_pdf bytes.
    digest = hashlib.sha256(base_pdf).digest()
    contents_hex = digest.hex().upper().encode("ascii")
    trailer = b" >>\nendobj\n%%EOF\n"
    # Reserve exact ByteRange values cleanly.
    start_after_contents = len(prefix) + 20 + len(b"] /Contents <") + len(contents_hex) + 1
    byte_range_tail = f"{start_after_contents:010d} {len(trailer):08d}".encode("ascii")
    signed = prefix + byte_range_tail + b"] /Contents <" + contents_hex + b">" + trailer
    return signed, digest


def verify_synthetic_signed_pdf(pdf_bytes: bytes) -> dict[str, Any]:
    """Test-only verifier simulating P4's verify_pdf on synthetic signed PDFs."""
    if not pdf_bytes.startswith(b"%PDF-") or b"/ByteRange" not in pdf_bytes or b"/Contents <" not in pdf_bytes:
        return {"integrity_ok": False, "cryptographic_validity": False, "bottom_line": False}
    try:
        br_idx = pdf_bytes.index(b"/ByteRange [0 ")
        br_end = pdf_bytes.index(b"]", br_idx)
        parts = pdf_bytes[br_idx + len(b"/ByteRange [") : br_end].decode("ascii").split()
        covered_len = int(parts[1])
        c_start = pdf_bytes.index(b"/Contents <", br_end) + len(b"/Contents <")
        c_end = pdf_bytes.index(b">", c_start)
        embedded_hex = pdf_bytes[c_start:c_end].decode("ascii").lower()
        actual_hex = hashlib.sha256(pdf_bytes[:covered_len]).hexdigest().lower()
        intact = hmac.compare_digest(embedded_hex, actual_hex)
        return {"integrity_ok": intact, "cryptographic_validity": intact, "bottom_line": intact}
    except Exception:
        return {"integrity_ok": False, "cryptographic_validity": False, "bottom_line": False}


def make_synthetic_png() -> bytes:
    """Minimal PNG header + IEND chunk for ID card upload tests."""
    return b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 17 + b"\x00\x00\x00\x00IEND\xaeB`\x82"
