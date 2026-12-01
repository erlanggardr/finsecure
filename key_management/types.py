"""Core data types, canonical encoding, UnlockContext, and PrivateKeyHandle."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Iterable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .errors import (
    ForbiddenError,
    IntegrityFailedError,
    InvalidInputError,
    KeyMismatchError,
    KeyNotFoundError,
    LockedError,
)

AEAD_VERSION = 1
AEAD_ALGORITHM = "AES-256-GCM"
AES_KEY_SIZE = 32
GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16
MAX_AEAD_PLAINTEXT_BYTES = 64 * 1024 * 1024

RSA_KEY_BITS = 3072
RSA_PUBLIC_EXPONENT = 65537
RSA_ALGORITHM_NAME = "RSA-3072"
RSA_CIPHERTEXT_SIZE = 384

ENVELOPE_VERSION = 1
ENVELOPE_ALGORITHM = "RSA-OAEP-3072-SHA256"
MAX_ENVELOPE_JSON_BYTES = 8192
MAX_AEAD_JSON_BYTES = 128 * 1024 * 1024

_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_UUID_CANONICAL_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


class KeyPurpose(str, Enum):
    SHARING = "SHARING"
    SIGNING = "SIGNING"


class KeyStatus(str, Enum):
    ACTIVE = "ACTIVE"
    RETIRED = "RETIRED"


class UnlockScope(str, Enum):
    KEY_WRAP = "key_wrap"
    KEY_MANAGE = "key_manage"
    KEY_SHARE_UNWRAP = "key_share_unwrap"
    KEY_SIGN = "key_sign"


DEFAULT_UNLOCK_SCOPES: frozenset[UnlockScope] = frozenset(
    {
        UnlockScope.KEY_WRAP,
        UnlockScope.KEY_MANAGE,
        UnlockScope.KEY_SHARE_UNWRAP,
    }
)


class WrapPurpose(str, Enum):
    SHARE_KEY = "share-key"
    SHARE_KEY_OWNER = "share-key-owner"
    SHARE_KEY_RECIPIENT = "share-key-recipient"
    PRIVATE_KEY = "private-key"
    PRIVATE_KEY_SHARING = "private-key:SHARING"
    PRIVATE_KEY_SIGNING = "private-key:SIGNING"
    DEK = "dek"


ALLOWED_WRAP_PURPOSES: frozenset[str] = frozenset(
    {p.value for p in WrapPurpose} | {p.value for p in KeyPurpose}
)


def is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def normalize_id(value: Any, field_name: str = "id") -> str:
    """Validate and normalize an identifier (int, UUID, or clean non-empty string)."""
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
            raise InvalidInputError(f"{field_name} contains invalid whitespace or control characters")
        if _UUID_CANONICAL_RE.match(value):
            return str(uuid.UUID(value))
        return value
    raise InvalidInputError(f"{field_name} must be an integer, UUID, or non-empty string")


def normalize_purpose(purpose: KeyPurpose | str) -> KeyPurpose:
    if isinstance(purpose, KeyPurpose):
        return purpose
    if isinstance(purpose, str):
        try:
            return KeyPurpose(purpose)
        except ValueError:
            pass
    raise InvalidInputError("Unsupported key purpose; expected SHARING or SIGNING")


def normalize_wrap_purpose(purpose: WrapPurpose | KeyPurpose | str) -> str:
    if isinstance(purpose, (WrapPurpose, KeyPurpose)):
        value = purpose.value
    elif isinstance(purpose, str):
        value = purpose
    else:
        raise InvalidInputError("Invalid wrap purpose")
    if value not in ALLOWED_WRAP_PURPOSES:
        raise InvalidInputError("Unsupported wrap purpose")
    return value


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    if not isinstance(payload, dict):
        raise InvalidInputError("Canonical JSON payload must be a dict")
    try:
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise InvalidInputError("Payload is not JSON-serializable") from exc


def canonical_utc_iso(value: datetime | str, *, strict_str: bool = True) -> str:
    """Validate and format a UTC timestamp in strict YYYY-MM-DDTHH:MM:SSZ form."""
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise InvalidInputError("Datetime must be timezone-aware")
        utc_dt = value.astimezone(timezone.utc)
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, str):
        if not strict_str:
            raise InvalidInputError("Non-strict timestamp strings are not allowed")
        if not _ISO_UTC_RE.match(value):
            raise InvalidInputError("Timestamp must match canonical UTC ISO-8601 format YYYY-MM-DDTHH:MM:SSZ")
        try:
            datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError as exc:
            raise InvalidInputError("Invalid calendar timestamp") from exc
        return value
    raise InvalidInputError("Timestamp must be an aware datetime or canonical UTC ISO-8601 string")


def parse_canonical_utc_iso(value: datetime | str) -> datetime:
    iso = canonical_utc_iso(value)
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _normalize_aad_value(val: Any) -> Any:
    if isinstance(val, uuid.UUID):
        return str(val)
    if isinstance(val, datetime):
        return canonical_utc_iso(val)
    if isinstance(val, Enum):
        return val.value
    if val is None or isinstance(val, (str, bool, int, float)):
        return val
    raise InvalidInputError(f"Unsupported AAD field type: {type(val).__name__}")


def canonical_aad(context: str, **fields: Any) -> bytes:
    """Deterministically encode AAD metadata as UTF-8 canonical JSON."""
    if not isinstance(context, str) or not context or any(ord(c) < 32 for c in context):
        raise InvalidInputError("AAD context must be a non-empty printable string")
    if "context" in fields:
        raise InvalidInputError("AAD fields must not override 'context'")
    normalized: dict[str, Any] = {"context": context}
    for key, val in fields.items():
        normalized[key] = _normalize_aad_value(val)
    return canonical_json_bytes(normalized)


def b64_encode(data: bytes) -> str:
    if not isinstance(data, bytes):
        raise InvalidInputError("Base64 input must be bytes")
    return base64.b64encode(data).decode("ascii")


def b64_decode_strict(
    value: str,
    *,
    expected_length: int | None = None,
    max_length: int | None = None,
) -> bytes:
    """Strictly decode canonical Base64 without whitespace or non-zero padding bits."""
    if not isinstance(value, str):
        raise InvalidInputError("Base64 value must be a string")
    if not value.isascii() or any(ch.isspace() for ch in value):
        raise InvalidInputError("Base64 string contains non-ASCII or whitespace characters")
    if expected_length is not None and expected_length > 0 and not value:
        raise InvalidInputError("Base64 string must not be empty")
    if max_length is not None and len(value) > ((max_length + 2) // 3) * 4 + 4:
        raise InvalidInputError("Base64 string exceeds maximum allowed length")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InvalidInputError("Malformed Base64 encoding") from exc
    if base64.b64encode(raw).decode("ascii") != value:
        raise InvalidInputError("Non-canonical Base64 encoding")
    if expected_length is not None and len(raw) != expected_length:
        raise InvalidInputError(f"Expected {expected_length} decoded bytes, got {len(raw)}")
    if max_length is not None and len(raw) > max_length:
        raise InvalidInputError("Decoded bytes exceed maximum allowed length")
    return raw


@dataclass(frozen=True)
class AeadBlob:
    version: int
    algorithm: str
    nonce: bytes
    ciphertext_and_tag: bytes

    def __repr__(self) -> str:
        return (
            f"AeadBlob(version={self.version!r}, algorithm={self.algorithm!r}, "
            f"nonce_len={len(self.nonce)}, ciphertext_len={len(self.ciphertext_and_tag)})"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "nonce": b64_encode(self.nonce),
            "ciphertext_and_tag": b64_encode(self.ciphertext_and_tag),
        }

    def to_json(self) -> str:
        return canonical_json_bytes(self.to_dict()).decode("utf-8")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AeadBlob":
        if not isinstance(data, dict):
            raise InvalidInputError("AeadBlob must be a JSON object")
        expected_keys = {"version", "algorithm", "nonce", "ciphertext_and_tag"}
        if set(data.keys()) != expected_keys:
            raise InvalidInputError("AeadBlob object has missing or unexpected fields")
        version = data["version"]
        algorithm = data["algorithm"]
        if not is_exact_int(version) or version != AEAD_VERSION:
            raise InvalidInputError("Unsupported AEAD version")
        if algorithm != AEAD_ALGORITHM:
            raise InvalidInputError("Unsupported AEAD algorithm")
        nonce = b64_decode_strict(data["nonce"], expected_length=GCM_NONCE_SIZE)
        ct = b64_decode_strict(
            data["ciphertext_and_tag"],
            max_length=MAX_AEAD_PLAINTEXT_BYTES + GCM_TAG_SIZE,
        )
        if len(ct) < GCM_TAG_SIZE:
            raise InvalidInputError("AEAD ciphertext is shorter than authentication tag")
        return cls(version=version, algorithm=algorithm, nonce=nonce, ciphertext_and_tag=ct)

    @classmethod
    def from_json(cls, raw: str | bytes) -> "AeadBlob":
        if isinstance(raw, bytes):
            if len(raw) > MAX_AEAD_JSON_BYTES:
                raise InvalidInputError("AeadBlob JSON exceeds maximum size")
            try:
                raw_str = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise InvalidInputError("AeadBlob JSON must be valid UTF-8") from exc
        elif isinstance(raw, str):
            if len(raw.encode("utf-8")) > MAX_AEAD_JSON_BYTES:
                raise InvalidInputError("AeadBlob JSON exceeds maximum size")
            raw_str = raw
        else:
            raise InvalidInputError("AeadBlob JSON must be str or bytes")
        try:
            parsed = json.loads(raw_str)
        except json.JSONDecodeError as exc:
            raise InvalidInputError("Invalid AeadBlob JSON") from exc
        return cls.from_dict(parsed)


@dataclass(frozen=True)
class WrappedBlob:
    version: int
    algorithm: str
    purpose: str
    nonce: bytes
    ciphertext_and_tag: bytes

    def __repr__(self) -> str:
        return (
            f"WrappedBlob(version={self.version!r}, algorithm={self.algorithm!r}, "
            f"purpose={self.purpose!r}, nonce_len={len(self.nonce)}, "
            f"ciphertext_len={len(self.ciphertext_and_tag)})"
        )

    def to_aead_blob(self) -> AeadBlob:
        return AeadBlob(
            version=self.version,
            algorithm=self.algorithm,
            nonce=self.nonce,
            ciphertext_and_tag=self.ciphertext_and_tag,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "purpose": self.purpose,
            "nonce": b64_encode(self.nonce),
            "ciphertext_and_tag": b64_encode(self.ciphertext_and_tag),
        }

    def to_json(self) -> str:
        return canonical_json_bytes(self.to_dict()).decode("utf-8")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WrappedBlob":
        if not isinstance(data, dict):
            raise InvalidInputError("WrappedBlob must be a JSON object")
        expected_keys = {"version", "algorithm", "purpose", "nonce", "ciphertext_and_tag"}
        if set(data.keys()) != expected_keys:
            raise InvalidInputError("WrappedBlob object has missing or unexpected fields")
        purpose = normalize_wrap_purpose(data["purpose"])
        aead = AeadBlob.from_dict(
            {
                "version": data["version"],
                "algorithm": data["algorithm"],
                "nonce": data["nonce"],
                "ciphertext_and_tag": data["ciphertext_and_tag"],
            }
        )
        return cls(
            version=aead.version,
            algorithm=aead.algorithm,
            purpose=purpose,
            nonce=aead.nonce,
            ciphertext_and_tag=aead.ciphertext_and_tag,
        )

    @classmethod
    def from_json(cls, raw: str | bytes) -> "WrappedBlob":
        if isinstance(raw, bytes):
            if not raw or len(raw) > 65536:
                raise InvalidInputError("WrappedBlob JSON invalid or exceeds maximum size")
            try:
                raw_str = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise InvalidInputError("WrappedBlob JSON must be valid UTF-8") from exc
        elif isinstance(raw, str):
            if len(raw.encode("utf-8")) > 65536:
                raise InvalidInputError("WrappedBlob JSON exceeds maximum size")
            raw_str = raw
        else:
            raise InvalidInputError("WrappedBlob JSON must be str or bytes")
        try:
            parsed = json.loads(raw_str)
        except json.JSONDecodeError as exc:
            raise InvalidInputError("Invalid WrappedBlob JSON") from exc
        return cls.from_dict(parsed)


@dataclass(frozen=True)
class PublicKeyRef:
    key_id: str
    user_id: str
    purpose: str
    public_pem: str
    fingerprint: str
    status: str
    algorithm: str = RSA_ALGORITHM_NAME
    created_at: str | None = None
    retired_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "user_id": self.user_id,
            "purpose": self.purpose,
            "algorithm": self.algorithm,
            "public_pem": self.public_pem,
            "fingerprint": self.fingerprint,
            "status": self.status,
            "created_at": self.created_at,
            "retired_at": self.retired_at,
        }


@dataclass(frozen=True)
class KeyEnvelope:
    v: int
    alg: str
    grant_id: str
    owner_id: str
    recipient_id: str
    recipient_key_id: str
    expires_at: str
    wrapped_ssk: bytes

    def __repr__(self) -> str:
        return (
            f"KeyEnvelope(v={self.v!r}, alg={self.alg!r}, grant_id={self.grant_id!r}, "
            f"owner_id={self.owner_id!r}, recipient_id={self.recipient_id!r}, "
            f"recipient_key_id={self.recipient_key_id!r}, expires_at={self.expires_at!r}, "
            f"wrapped_ssk_len={len(self.wrapped_ssk)})"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "alg": self.alg,
            "grant_id": self.grant_id,
            "owner_id": self.owner_id,
            "recipient_id": self.recipient_id,
            "recipient_key_id": self.recipient_key_id,
            "expires_at": self.expires_at,
            "wrapped_ssk": b64_encode(self.wrapped_ssk),
        }

    def to_json(self) -> str:
        return canonical_json_bytes(self.to_dict()).decode("utf-8")

    def sha256_digest(self) -> str:
        return hashlib.sha256(canonical_json_bytes(self.to_dict())).hexdigest()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KeyEnvelope":
        from .envelopes import parse_envelope

        return parse_envelope(data)

    @classmethod
    def from_json(cls, raw: str | bytes) -> "KeyEnvelope":
        from .envelopes import parse_envelope

        return parse_envelope(raw)


class UnlockContext:
    """Short-lived, actor- and scope-bound handle holding a transient MUK in memory."""

    DEFAULT_TTL_SECONDS = 300.0
    MAX_TTL_SECONDS = 900.0

    def __init__(
        self,
        *,
        user_id: str,
        muk: bytes,
        scopes: frozenset[UnlockScope],
        ttl_seconds: float,
        clock: Callable[[], float],
        session_key: str | None = None,
    ):
        self.user_id = user_id
        self.scopes = scopes
        self._muk: bytes | None = muk
        self._clock = clock
        self._expires_at = clock() + ttl_seconds
        self._session_key = session_key
        self._closed = False

    @classmethod
    def _normalize_scopes(cls, scopes: Iterable[UnlockScope | str] | None) -> frozenset[UnlockScope]:
        if scopes is None:
            return DEFAULT_UNLOCK_SCOPES
        parsed: set[UnlockScope] = set()
        for item in scopes:
            if isinstance(item, UnlockScope):
                parsed.add(item)
            elif isinstance(item, str):
                try:
                    parsed.add(UnlockScope(item))
                except ValueError as exc:
                    raise InvalidInputError(f"Unknown unlock scope: {item!r}") from exc
            else:
                raise InvalidInputError("Invalid unlock scope type")
        if not parsed:
            raise InvalidInputError("Unlock context must include at least one scope")
        return frozenset(parsed)

    @classmethod
    def _validate_ttl(cls, ttl_seconds: float) -> float:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise InvalidInputError("ttl_seconds must be a positive number")
        ttl = float(ttl_seconds)
        if not math.isfinite(ttl) or ttl <= 0 or ttl > cls.MAX_TTL_SECONDS:
            raise InvalidInputError(f"ttl_seconds must be a finite number in (0, {cls.MAX_TTL_SECONDS}]")
        return ttl

    @classmethod
    def from_muk(
        cls,
        user_id: Any,
        muk: bytes,
        *,
        scopes: Iterable[UnlockScope | str] | None = None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        session_key: str | None = None,
    ) -> "UnlockContext":
        norm_uid = normalize_id(user_id, "user_id")
        if not isinstance(muk, bytes) or len(muk) != AES_KEY_SIZE:
            raise InvalidInputError("MUK must be 32 bytes")
        ttl = cls._validate_ttl(ttl_seconds)
        norm_scopes = cls._normalize_scopes(scopes)
        return cls(
            user_id=norm_uid,
            muk=bytes(muk),
            scopes=norm_scopes,
            ttl_seconds=ttl,
            clock=clock,
            session_key=session_key,
        )

    @classmethod
    def from_password(
        cls,
        user: Any,
        password: str,
        *,
        scopes: Iterable[UnlockScope | str] | None = None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> "UnlockContext":
        if user is None or not getattr(user, "pk", None):
            raise ForbiddenError("Authenticated user is required")
        if not isinstance(password, str) or not password:
            raise InvalidInputError("Password must be a non-empty string")

        from vault import keys as vault_keys
        from vault.crypto_engine import IntegrityError as VaultIntegrityError
        from vault.models import UserKey

        try:
            record = UserKey.objects.get(user=user)
        except UserKey.DoesNotExist as exc:
            raise KeyNotFoundError("User vault master key is not provisioned") from exc

        try:
            muk = vault_keys.unlock_muk(
                password,
                bytes(record.kdf_salt),
                bytes(record.wrapped_muk),
                user.pk,
                record.kdf_iterations,
            )
        except VaultIntegrityError:
            raise LockedError("Invalid credentials or vault locked") from None

        try:
            return cls.from_muk(
                user.pk,
                muk,
                scopes=scopes,
                ttl_seconds=ttl_seconds,
                clock=clock,
            )
        finally:
            del muk

    @classmethod
    def from_request(
        cls,
        request: Any,
        *,
        scopes: Iterable[UnlockScope | str] | None = None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> "UnlockContext":
        user = getattr(request, "user", None)
        if user is None or not getattr(user, "is_authenticated", False) or not getattr(user, "pk", None):
            raise LockedError("Authentication is required to unlock the vault")

        from vault import service as vault_service

        session = getattr(request, "session", None)
        session_key = getattr(session, "session_key", None)
        if not session_key:
            raise LockedError("Vault session is locked")
        muk = vault_service.get_muk(request)
        if muk is None:
            raise LockedError("Vault is locked; sign in again to unlock")
        return cls.from_muk(
            user.pk,
            muk,
            scopes=scopes,
            ttl_seconds=ttl_seconds,
            clock=clock,
            session_key=session_key,
        )

    @property
    def is_closed(self) -> bool:
        return self._closed or self._muk is None

    @property
    def is_expired(self) -> bool:
        return self._clock() >= self._expires_at

    def remaining_ttl_seconds(self) -> float:
        if self.is_closed:
            return 0.0
        rem = self._expires_at - self._clock()
        return max(0.0, rem)

    def close(self) -> None:
        self._closed = True
        self._muk = None
        self._session_key = None

    def __enter__(self) -> "UnlockContext":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __repr__(self) -> str:
        active = not self.is_closed and not self.is_expired
        scope_names = sorted(s.value for s in self.scopes)
        return f"UnlockContext(user_id={self.user_id!r}, scopes={scope_names!r}, active={active})"

    __str__ = __repr__

    def __getstate__(self):
        raise TypeError("UnlockContext cannot be serialized")

    def __reduce__(self):
        raise TypeError("UnlockContext cannot be pickled")

    def __copy__(self):
        raise TypeError("UnlockContext cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("UnlockContext cannot be copied")

    def _require_muk(self, expected_user_id: Any, required_scope: UnlockScope) -> bytes:
        if self._closed or self._muk is None:
            raise LockedError("Unlock context is closed")
        if self._clock() >= self._expires_at:
            self.close()
            raise LockedError("Unlock context has expired")
        if self._session_key is not None:
            from vault.keyring import keyring

            if keyring.get(self._session_key) is None:
                self.close()
                raise LockedError("Vault session is locked")
        target_uid = normalize_id(expected_user_id, "user_id")
        if self.user_id != target_uid:
            raise ForbiddenError("Unlock context does not match target user")
        if required_scope not in self.scopes:
            raise ForbiddenError(f"Unlock context lacks required scope: {required_scope.value}")
        return self._muk


class PrivateKeyHandle:
    """Short-lived, purpose-bound in-memory handle wrapping an unlocked RSA-3072 private key."""

    def __init__(
        self,
        *,
        key_id: str,
        user_id: str,
        purpose: KeyPurpose,
        public_fingerprint: str,
        public_pem: str,
        private_key: rsa.RSAPrivateKey,
        ttl_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        algorithm: str = RSA_ALGORITHM_NAME,
    ):
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise InvalidInputError("ttl_seconds must be a positive number")
        ttl = float(ttl_seconds)
        if not math.isfinite(ttl) or ttl <= 0 or ttl > UnlockContext.MAX_TTL_SECONDS:
            raise InvalidInputError(
                f"ttl_seconds must be a finite number in (0, {UnlockContext.MAX_TTL_SECONDS}]"
            )
        self.key_id = key_id
        self.user_id = user_id
        self.purpose = purpose
        self.public_fingerprint = public_fingerprint
        self.public_pem = public_pem
        self.algorithm = algorithm
        self._private_key: rsa.RSAPrivateKey | None = private_key
        self._clock = clock
        self._expires_at = clock() + ttl
        self._closed = False

    @property
    def is_closed(self) -> bool:
        return self._closed or self._private_key is None

    @property
    def is_expired(self) -> bool:
        return self._clock() >= self._expires_at

    def close(self) -> None:
        self._closed = True
        self._private_key = None

    def __enter__(self) -> "PrivateKeyHandle":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __repr__(self) -> str:
        active = not self.is_closed and not self.is_expired
        return (
            f"PrivateKeyHandle(key_id={self.key_id!r}, user_id={self.user_id!r}, "
            f"purpose={self.purpose.value!r}, fingerprint={self.public_fingerprint!r}, active={active})"
        )

    __str__ = __repr__

    def __getstate__(self):
        raise TypeError("PrivateKeyHandle cannot be serialized")

    def __reduce__(self):
        raise TypeError("PrivateKeyHandle cannot be pickled")

    def __copy__(self):
        raise TypeError("PrivateKeyHandle cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("PrivateKeyHandle cannot be copied")

    def _require_active(
        self,
        *,
        expected_purpose: KeyPurpose | None = None,
        expected_user_id: Any | None = None,
    ) -> rsa.RSAPrivateKey:
        if self._closed or self._private_key is None:
            raise LockedError("Private key handle is closed")
        if self._clock() >= self._expires_at:
            self.close()
            raise LockedError("Private key handle has expired")
        if expected_user_id is not None and self.user_id != normalize_id(expected_user_id, "user_id"):
            raise ForbiddenError("Private key handle does not belong to target actor")
        if expected_purpose is not None and self.purpose != expected_purpose:
            raise KeyMismatchError(
                f"Key purpose mismatch: expected {expected_purpose.value}, got {self.purpose.value}"
            )
        return self._private_key

    def public_key(self) -> rsa.RSAPublicKey:
        return self._require_active().public_key()

    def decrypt_oaep_sha256(self, ciphertext: bytes, label: bytes) -> bytes:
        private_key = self._require_active(expected_purpose=KeyPurpose.SHARING)
        if not isinstance(ciphertext, bytes) or len(ciphertext) != RSA_CIPHERTEXT_SIZE:
            raise InvalidInputError(f"Expected {RSA_CIPHERTEXT_SIZE}-byte RSA-3072 ciphertext")
        if not isinstance(label, bytes):
            raise InvalidInputError("OAEP label must be bytes")
        try:
            plaintext = private_key.decrypt(
                ciphertext,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=label,
                ),
            )
        except ValueError:
            raise IntegrityFailedError("Envelope decryption failed") from None
        if len(plaintext) != AES_KEY_SIZE:
            raise IntegrityFailedError("Decrypted share key has invalid length")
        return plaintext

    def sign_pkcs1v15_sha256(self, data: bytes) -> bytes:
        private_key = self._require_active(expected_purpose=KeyPurpose.SIGNING)
        if not isinstance(data, bytes):
            raise InvalidInputError("Data to sign must be bytes")
        return private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())

    def sign_pss_sha256(self, data: bytes) -> bytes:
        private_key = self._require_active(expected_purpose=KeyPurpose.SIGNING)
        if not isinstance(data, bytes):
            raise InvalidInputError("Data to sign must be bytes")
        return private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

    def verify_certificate_binding(self, certificate: x509.Certificate | bytes | str) -> str:
        """Ensure an X.509 certificate's public key SPKI matches this signing key's fingerprint."""
        self._require_active(expected_purpose=KeyPurpose.SIGNING)
        cert_obj: x509.Certificate
        if isinstance(certificate, x509.Certificate):
            cert_obj = certificate
        elif isinstance(certificate, str):
            try:
                cert_obj = x509.load_pem_x509_certificate(certificate.encode("utf-8"))
            except ValueError as exc:
                raise InvalidInputError("Invalid PEM certificate") from exc
        elif isinstance(certificate, bytes):
            try:
                if b"-----BEGIN CERTIFICATE-----" in certificate:
                    cert_obj = x509.load_pem_x509_certificate(certificate)
                else:
                    cert_obj = x509.load_der_x509_certificate(certificate)
            except ValueError as exc:
                raise InvalidInputError("Invalid X.509 certificate") from exc
        else:
            raise InvalidInputError("Certificate must be an x509.Certificate, PEM, or DER bytes")

        spki_der = cert_obj.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cert_fp = hashlib.sha256(spki_der).hexdigest()
        if not hmac.compare_digest(cert_fp, self.public_fingerprint):
            raise KeyMismatchError("Certificate public key does not match signing key fingerprint")
        return cert_fp

    def to_pkcs8_der(self) -> bytes:
        """In-memory PKCS#8 DER export strictly for approved SIGNING adapters (e.g., pyhanko)."""
        private_key = self._require_active(expected_purpose=KeyPurpose.SIGNING)
        return private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def private_bytes(
        self,
        encoding: serialization.Encoding,
        format: serialization.PrivateFormat,
        encryption_algorithm: serialization.KeySerializationEncryption,
    ) -> bytes:
        """Restricted adapter compatible with P4's pyhanko SimpleSigner construction."""
        if (
            encoding != serialization.Encoding.DER
            or format != serialization.PrivateFormat.PKCS8
            or not isinstance(encryption_algorithm, serialization.NoEncryption)
        ):
            raise InvalidInputError(
                "Only unencrypted in-memory PKCS#8 DER serialization is permitted on signing handles"
            )
        return self.to_pkcs8_der()


__all__ = [
    "AEAD_VERSION",
    "AEAD_ALGORITHM",
    "AES_KEY_SIZE",
    "GCM_NONCE_SIZE",
    "GCM_TAG_SIZE",
    "MAX_AEAD_PLAINTEXT_BYTES",
    "RSA_KEY_BITS",
    "RSA_PUBLIC_EXPONENT",
    "RSA_ALGORITHM_NAME",
    "RSA_CIPHERTEXT_SIZE",
    "ENVELOPE_VERSION",
    "ENVELOPE_ALGORITHM",
    "MAX_ENVELOPE_JSON_BYTES",
    "KeyPurpose",
    "KeyStatus",
    "UnlockScope",
    "DEFAULT_UNLOCK_SCOPES",
    "WrapPurpose",
    "ALLOWED_WRAP_PURPOSES",
    "is_exact_int",
    "normalize_id",
    "normalize_purpose",
    "normalize_wrap_purpose",
    "canonical_json_bytes",
    "canonical_utc_iso",
    "parse_canonical_utc_iso",
    "canonical_aad",
    "b64_encode",
    "b64_decode_strict",
    "AeadBlob",
    "WrappedBlob",
    "PublicKeyRef",
    "KeyEnvelope",
    "UnlockContext",
    "PrivateKeyHandle",
]
