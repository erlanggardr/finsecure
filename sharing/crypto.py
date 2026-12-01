"""Production adapter to Person 2's key_management service facade.

No test stubs live in this module. If key_management is not installed in
production, cryptographic calls fail loudly with ImproperlyConfigured.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime
from typing import Any, Iterator, Protocol

from django.core.exceptions import ImproperlyConfigured


class CryptoBackend(Protocol):
    def generate_share_key(self) -> bytes: ...
    def encrypt_aead(self, key: bytes, plaintext: bytes, aad: bytes) -> Any: ...
    def decrypt_aead(self, key: bytes, blob: Any, aad: bytes) -> bytes: ...
    def wrap_for_user(
        self,
        user_id: Any,
        purpose: str,
        raw_key: bytes,
        unlock_context: Any,
        aad: bytes,
    ) -> Any: ...
    def unwrap_for_user(
        self,
        user_id: Any,
        purpose: str,
        wrapped: Any,
        unlock_context: Any,
        aad: bytes,
    ) -> bytes: ...
    def get_active_public_key(self, user_id: Any, purpose: str) -> Any: ...
    def get_public_key_by_id(
        self,
        key_id: Any,
        *,
        expected_user_id: Any | None = None,
        expected_purpose: str | None = None,
        allow_retired: bool = True,
    ) -> Any: ...
    def unlock_private_key(
        self,
        user_id: Any,
        key_id: Any,
        purpose: str,
        unlock_context: Any,
        *,
        allow_retired: bool | None = None,
    ) -> Any: ...
    def make_envelope(
        self,
        ssk: bytes,
        public_key_ref: Any,
        grant_id: Any,
        owner_id: Any,
        recipient_id: Any,
        expires_at: datetime | str,
        *,
        now: datetime | None = None,
    ) -> Any: ...
    def open_envelope(
        self,
        envelope: Any,
        private_key_handle: Any,
        expected_grant_id: Any,
        expected_recipient_id: Any,
        *,
        expected_owner_id: Any | None = None,
        expected_expires_at: datetime | str | None = None,
        expected_envelope_sha256: str | None = None,
        now: datetime | None = None,
    ) -> bytes: ...
    def parse_envelope(self, raw: Any) -> Any: ...
    def parse_wrapped_blob(self, raw: str | bytes) -> Any: ...
    def make_aead_blob(
        self,
        *,
        version: int,
        algorithm: str,
        nonce: bytes,
        ciphertext_and_tag: bytes,
    ) -> Any: ...
    def build_shared_document_aad(
        self,
        grant_id: Any,
        original_version_id: Any,
        shared_item_id: Any,
        recipient_id: Any,
        *,
        algorithm_version: int = 1,
    ) -> bytes: ...
    def build_share_key_wrap_aad(self, grant_id: Any, user_id: Any, role: str) -> bytes: ...


class KeyManagementBackend:
    """Delegates all cryptographic operations directly to key_management.services."""

    @staticmethod
    def _km():
        try:
            from key_management import services as km_services
        except ImportError as exc:
            raise ImproperlyConfigured(
                "key_management app is required for sharing cryptographic operations"
            ) from exc
        return km_services

    def generate_share_key(self) -> bytes:
        return self._km().generate_share_key()

    def encrypt_aead(self, key: bytes, plaintext: bytes, aad: bytes) -> Any:
        return self._km().encrypt_aead(key, plaintext, aad)

    def decrypt_aead(self, key: bytes, blob: Any, aad: bytes) -> bytes:
        return self._km().decrypt_aead(key, blob, aad)

    def wrap_for_user(
        self,
        user_id: Any,
        purpose: str,
        raw_key: bytes,
        unlock_context: Any,
        aad: bytes,
    ) -> Any:
        return self._km().wrap_for_user(user_id, purpose, raw_key, unlock_context, aad)

    def unwrap_for_user(
        self,
        user_id: Any,
        purpose: str,
        wrapped: Any,
        unlock_context: Any,
        aad: bytes,
    ) -> bytes:
        return self._km().unwrap_for_user(user_id, purpose, wrapped, unlock_context, aad)

    def get_active_public_key(self, user_id: Any, purpose: str) -> Any:
        return self._km().get_active_public_key(user_id, purpose)

    def get_public_key_by_id(
        self,
        key_id: Any,
        *,
        expected_user_id: Any | None = None,
        expected_purpose: str | None = None,
        allow_retired: bool = True,
    ) -> Any:
        return self._km().get_public_key_by_id(
            key_id,
            expected_user_id=expected_user_id,
            expected_purpose=expected_purpose,
            allow_retired=allow_retired,
        )

    def unlock_private_key(
        self,
        user_id: Any,
        key_id: Any,
        purpose: str,
        unlock_context: Any,
        *,
        allow_retired: bool | None = None,
    ) -> Any:
        return self._km().unlock_private_key(
            user_id,
            key_id,
            purpose,
            unlock_context,
            allow_retired=allow_retired,
        )

    def make_envelope(
        self,
        ssk: bytes,
        public_key_ref: Any,
        grant_id: Any,
        owner_id: Any,
        recipient_id: Any,
        expires_at: datetime | str,
        *,
        now: datetime | None = None,
    ) -> Any:
        return self._km().make_envelope(
            ssk,
            public_key_ref,
            grant_id,
            owner_id,
            recipient_id,
            expires_at,
            now=now,
        )

    def open_envelope(
        self,
        envelope: Any,
        private_key_handle: Any,
        expected_grant_id: Any,
        expected_recipient_id: Any,
        *,
        expected_owner_id: Any | None = None,
        expected_expires_at: datetime | str | None = None,
        expected_envelope_sha256: str | None = None,
        now: datetime | None = None,
    ) -> bytes:
        return self._km().open_envelope(
            envelope,
            private_key_handle,
            expected_grant_id,
            expected_recipient_id,
            expected_owner_id=expected_owner_id,
            expected_expires_at=expected_expires_at,
            expected_envelope_sha256=expected_envelope_sha256,
            now=now,
        )

    def parse_envelope(self, raw: Any) -> Any:
        return self._km().parse_envelope(raw)

    def parse_wrapped_blob(self, raw: str | bytes) -> Any:
        return self._km().WrappedBlob.from_json(raw)

    def make_aead_blob(
        self,
        *,
        version: int,
        algorithm: str,
        nonce: bytes,
        ciphertext_and_tag: bytes,
    ) -> Any:
        return self._km().AeadBlob(
            version=version,
            algorithm=algorithm,
            nonce=nonce,
            ciphertext_and_tag=ciphertext_and_tag,
        )

    def build_shared_document_aad(
        self,
        grant_id: Any,
        original_version_id: Any,
        shared_item_id: Any,
        recipient_id: Any,
        *,
        algorithm_version: int = 1,
    ) -> bytes:
        return self._km().build_shared_document_aad(
            grant_id,
            original_version_id,
            shared_item_id,
            recipient_id,
            algorithm_version=algorithm_version,
        )

    def build_share_key_wrap_aad(self, grant_id: Any, user_id: Any, role: str) -> bytes:
        return self._km().build_share_key_wrap_aad(grant_id, user_id, role)


_default_backend = KeyManagementBackend()
_active_backend: ContextVar[CryptoBackend | None] = ContextVar(
    "sharing_active_crypto_backend",
    default=None,
)


def get_crypto_backend() -> CryptoBackend:
    override = _active_backend.get()
    return override if override is not None else _default_backend


@contextmanager
def override_crypto_backend(backend: CryptoBackend) -> Iterator[None]:
    """Context manager for injecting a test crypto adapter during unit tests."""
    token = _active_backend.set(backend)
    try:
        yield
    finally:
        _active_backend.reset(token)


__all__ = [
    "CryptoBackend",
    "KeyManagementBackend",
    "get_crypto_backend",
    "override_crypto_backend",
]
