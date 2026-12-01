"""Private ciphertext storage for shared document copies.

Ciphertext blobs are stored outside STATIC_ROOT and without any public URL.
Reads are bounded and authenticated before plaintext is ever returned.
"""

from __future__ import annotations

import os
import re
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Iterator

from django.conf import settings

from .errors import IntegrityFailedError, InvalidInputError

MAX_SHARED_ITEM_BYTES = 25 * 1024 * 1024  # 25 MiB plaintext cap per item
MAX_GRANT_TOTAL_BYTES = 50 * 1024 * 1024  # 50 MiB total plaintext cap per grant
GCM_TAG_OVERHEAD = 16
MAX_SHARED_CIPHERTEXT_BYTES = MAX_SHARED_ITEM_BYTES + GCM_TAG_OVERHEAD

_SAFE_REF_RE = re.compile(r"^grants/[0-9a-f-]{36}/[0-9a-f-]{36}_[0-9a-f]{32}\.enc$")


class PrivateCiphertextStorage:
    """Filesystem-backed private ciphertext store with no public URL exposure."""

    def __init__(self, root: Path | str | None = None):
        self._explicit_root = Path(root).resolve() if root is not None else None

    @property
    def root(self) -> Path:
        if self._explicit_root is not None:
            return self._explicit_root
        configured = getattr(settings, "SHARING_STORAGE_ROOT", None)
        if configured is not None:
            return Path(configured).resolve()
        return (Path(settings.BASE_DIR) / "sharing_vault_data").resolve()

    def _resolve_ref(self, storage_ref: str) -> Path:
        if not isinstance(storage_ref, str) or not _SAFE_REF_RE.match(storage_ref):
            raise IntegrityFailedError("Invalid private storage reference")
        base = self.root
        candidate = (base / storage_ref).resolve()
        try:
            candidate.relative_to(base)
        except ValueError as exc:
            raise IntegrityFailedError("Private storage reference escapes root") from exc
        return candidate

    def stage(self, grant_id: uuid.UUID, shared_item_id: uuid.UUID, ciphertext: bytes) -> str:
        """Atomically write ciphertext bytes to a unique private path."""
        if not isinstance(ciphertext, bytes) or len(ciphertext) < GCM_TAG_OVERHEAD:
            raise InvalidInputError("Ciphertext payload is invalid")
        if len(ciphertext) > MAX_SHARED_CIPHERTEXT_BYTES:
            raise InvalidInputError("Ciphertext payload exceeds maximum size")

        storage_ref = f"grants/{grant_id}/{shared_item_id}_{uuid.uuid4().hex}.enc"
        dest = self._resolve_ref(storage_ref)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = dest.with_suffix(".tmp")
        try:
            with open(tmp_path, "wb") as handle:
                handle.write(ciphertext)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, dest)
        except Exception:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            raise
        return storage_ref

    def read(self, storage_ref: str, *, expected_length: int) -> bytes:
        """Read bounded ciphertext bytes from private storage."""
        if expected_length < GCM_TAG_OVERHEAD or expected_length > MAX_SHARED_CIPHERTEXT_BYTES:
            raise IntegrityFailedError("Recorded ciphertext length is out of bounds")
        path = self._resolve_ref(storage_ref)
        try:
            with open(path, "rb") as handle:
                data = handle.read(expected_length + 1)
        except FileNotFoundError as exc:
            raise IntegrityFailedError("Shared ciphertext object is missing") from exc
        except OSError as exc:
            raise IntegrityFailedError("Unable to read shared ciphertext object") from exc
        if len(data) != expected_length:
            raise IntegrityFailedError("Shared ciphertext length mismatch")
        return data

    def delete(self, storage_ref: str) -> None:
        """Best-effort removal of a staged or retired ciphertext file."""
        try:
            path = self._resolve_ref(storage_ref)
        except IntegrityFailedError:
            return
        try:
            if path.exists():
                path.unlink()
        except OSError:
            return


_default_storage = PrivateCiphertextStorage()
_active_storage: ContextVar[PrivateCiphertextStorage | None] = ContextVar(
    "sharing_active_storage",
    default=None,
)


def get_private_storage() -> PrivateCiphertextStorage:
    override = _active_storage.get()
    return override if override is not None else _default_storage


@contextmanager
def override_private_storage(storage_instance: PrivateCiphertextStorage) -> Iterator[None]:
    token = _active_storage.set(storage_instance)
    try:
        yield
    finally:
        _active_storage.reset(token)


__all__ = [
    "MAX_SHARED_ITEM_BYTES",
    "MAX_GRANT_TOTAL_BYTES",
    "MAX_SHARED_CIPHERTEXT_BYTES",
    "PrivateCiphertextStorage",
    "get_private_storage",
    "override_private_storage",
]
