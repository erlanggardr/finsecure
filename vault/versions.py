"""Immutable document version services and signed PDF persistence for the vault."""

from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from django.db import IntegrityError, connection, transaction
from django.db.models import Max

from sharing.errors import (
    ConflictError,
    ForbiddenError,
    IntegrityFailedError,
    InvalidInputError,
    NotFoundError,
    SignatureInvalidError,
    UnsupportedPdfError,
)
from sharing.types import (
    DocumentBytes,
    SignedVersionSummaryDTO,
    VersionDTO,
    canonical_utc_iso,
    extract_muk,
    parse_utc_datetime,
    parse_uuid,
)

from . import crypto_engine as ce
from . import keys, sealing, storage
from .models import DocumentVersion, SignedVersionMetadata, StoredObject

log = logging.getLogger(__name__)

MAX_SIGNED_PDF_BYTES = storage.RULES[storage.OFFICE]["max"]

_FORBIDDEN_SUMMARY_KEYS = frozenset(
    {
        "private_key",
        "private_pem",
        "private_der",
        "muk",
        "dek",
        "kek",
        "ssk",
        "raw_key",
        "secret",
        "password",
        "passphrase",
        "plaintext",
    }
)
_HEX_FINGERPRINT_RE = re.compile(r"^[0-9a-fA-F:_-]{16,128}$")
_FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def _emit_version_audit(
    *,
    actor: Any,
    event_type: str,
    outcome: str,
    reason_code: str = "",
    version_id: uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    try:
        from sharing.audit import record_audit_event
    except Exception:
        return
    record_audit_event(
        actor=actor,
        event_type=event_type,
        outcome=outcome,
        reason_code=reason_code,
        version_id=version_id,
        metadata=metadata,
    )


def _require_authenticated_actor(actor: Any) -> None:
    if (
        actor is None
        or not getattr(actor, "is_authenticated", False)
        or not getattr(actor, "is_active", False)
        or not getattr(actor, "pk", None)
    ):
        raise ForbiddenError("Authenticated active user is required")


def register_version_for_stored_object(
    stored_object: StoredObject,
    *,
    filename: str = "",
    content_type: str = "",
) -> DocumentVersion:
    """Idempotently ensure a StoredObject has a v1 DocumentVersion record."""
    version, _ = DocumentVersion.objects.get_or_create(
        stored_object=stored_object,
        defaults={
            "logical_document_id": stored_object.id,
            "owner_id": stored_object.owner_id,
            "category": stored_object.category,
            "ordinal": 1,
            "filename": storage.clean_filename(filename) if filename else "",
            "content_type": (content_type or "")[:128],
            "byte_length": stored_object.plain_size,
            "is_signed": False,
        },
    )
    return version


def sync_owner_versions(owner: Any) -> int:
    """Adapt any unversioned StoredObject rows for owner as v1 without decrypting."""
    owner_pk = getattr(owner, "pk", owner)
    missing = StoredObject.objects.filter(owner_id=owner_pk, document_version__isnull=True)
    created = 0
    for obj in missing.iterator():
        _, was_created = DocumentVersion.objects.get_or_create(
            stored_object=obj,
            defaults={
                "logical_document_id": obj.id,
                "owner_id": obj.owner_id,
                "category": obj.category,
                "ordinal": 1,
                "byte_length": obj.plain_size,
                "is_signed": False,
            },
        )
        if was_created:
            created += 1
    return created


def resolve_owned_version(actor: Any, version_id: Any) -> DocumentVersion:
    """Resolve a DocumentVersion strictly owned by actor.

    Accepts either a DocumentVersion.id or a legacy StoredObject.id (auto-adapting
    an unversioned StoredObject as v1). Missing or foreign IDs raise NotFoundError
    without revealing resource existence.
    """
    uid = parse_uuid(version_id, "version_id")
    version = (
        DocumentVersion.objects.select_related("stored_object", "signed_metadata")
        .filter(id=uid, owner_id=actor.pk)
        .first()
    )
    if version is not None:
        return version

    by_obj = (
        DocumentVersion.objects.select_related("stored_object", "signed_metadata")
        .filter(stored_object_id=uid, owner_id=actor.pk)
        .first()
    )
    if by_obj is not None:
        return by_obj

    obj = StoredObject.objects.filter(id=uid, owner_id=actor.pk).first()
    if obj is not None:
        return register_version_for_stored_object(obj)

    raise NotFoundError("Document version not found")


def version_to_dto(version: DocumentVersion) -> VersionDTO:
    summary_dto: SignedVersionSummaryDTO | None = None
    try:
        signed_meta = version.signed_metadata
    except SignedVersionMetadata.DoesNotExist:
        signed_meta = None

    if signed_meta is not None:
        summary_dto = SignedVersionSummaryDTO(
            signer_fingerprint=signed_meta.signer_fingerprint,
            field_name=signed_meta.signature_field_name,
            signed_at_claimed=(
                canonical_utc_iso(signed_meta.signed_at_claimed)
                if signed_meta.signed_at_claimed is not None
                else None
            ),
            metadata=dict(signed_meta.summary_metadata or {}),
        )

    return VersionDTO(
        version_id=str(version.id),
        logical_document_id=str(version.logical_document_id),
        owner_id=str(version.owner_id),
        category=version.category,
        ordinal=version.ordinal,
        parent_version_id=str(version.parent_version_id) if version.parent_version_id else None,
        filename=version.filename,
        content_type=version.content_type,
        byte_length=version.byte_length,
        is_signed=version.is_signed,
        created_at=canonical_utc_iso(version.created_at),
        signature_summary=summary_dto,
    )


def list_owned_versions(
    actor: Any,
    *,
    logical_document_id: Any | None = None,
    category: str | None = None,
    pdf_only: bool = False,
) -> list[VersionDTO]:
    """List immutable document versions owned by the authenticated actor."""
    _require_authenticated_actor(actor)
    sync_owner_versions(actor)

    qs = (
        DocumentVersion.objects.select_related("signed_metadata")
        .filter(owner_id=actor.pk)
        .order_by("logical_document_id", "ordinal")
    )
    if logical_document_id is not None:
        qs = qs.filter(logical_document_id=parse_uuid(logical_document_id, "logical_document_id"))
    if category is not None:
        qs = qs.filter(category=category)
    if pdf_only:
        qs = qs.filter(content_type="application/pdf")
    return [version_to_dto(v) for v in qs]


def read_owned_version(actor: Any, version_id: Any, unlock_context: Any) -> DocumentBytes:
    """Read and authenticate an exact immutable document version owned by actor."""
    _require_authenticated_actor(actor)
    try:
        version = resolve_owned_version(actor, version_id)
    except NotFoundError:
        _emit_version_audit(
            actor=actor,
            event_type="OWNED_VERSION_READ_DENIED",
            outcome="DENIED",
            reason_code="NOT_FOUND",
        )
        raise

    muk = extract_muk(actor, unlock_context, required_scope="key_wrap")
    try:
        try:
            loaded = storage.load_object(actor, muk, version.stored_object_id, cipher="aes")
        except storage.ObjectNotFound as exc:
            raise NotFoundError("Document version not found") from exc
        except ce.IntegrityError as exc:
            _emit_version_audit(
                actor=actor,
                event_type="OWNED_VERSION_READ_DENIED",
                outcome="FAILED",
                reason_code="INTEGRITY_FAILED",
                version_id=version.id,
            )
            raise IntegrityFailedError("Stored document failed integrity verification") from exc

        _emit_version_audit(
            actor=actor,
            event_type="OWNED_VERSION_READ",
            outcome="SUCCESS",
            version_id=version.id,
            metadata={"ordinal": version.ordinal, "is_signed": version.is_signed},
        )
        return DocumentBytes(
            version_id=str(version.id),
            filename=loaded.filename,
            content_type=loaded.mime,
            data=loaded.data,
        )
    finally:
        del muk


def _validate_signed_pdf_bytes(pdf_bytes: Any) -> bytes:
    if not isinstance(pdf_bytes, bytes):
        raise UnsupportedPdfError("Signed PDF payload must be bytes")
    if len(pdf_bytes) == 0:
        raise UnsupportedPdfError("Signed PDF payload must not be empty")
    if len(pdf_bytes) > MAX_SIGNED_PDF_BYTES:
        raise UnsupportedPdfError("Signed PDF exceeds maximum allowed size")
    if not pdf_bytes.startswith(b"%PDF-"):
        raise UnsupportedPdfError("Payload does not have a valid PDF header")
    if b"%%EOF" not in pdf_bytes[-4096:] and b"%%EOF" not in pdf_bytes:
        raise UnsupportedPdfError("Payload is missing a PDF end-of-file marker")
    if b"/ByteRange" not in pdf_bytes or b"/Contents" not in pdf_bytes:
        raise SignatureInvalidError("PDF does not contain an embedded signature dictionary")
    return pdf_bytes


def _parse_signature_summary(signature_summary: Any) -> tuple[str, str, datetime | None, dict[str, Any]]:
    if signature_summary is None:
        raise InvalidInputError("signature_summary is required")

    if isinstance(signature_summary, dict):
        fingerprint = (
            signature_summary.get("certificate_fingerprint")
            or signature_summary.get("signer_fingerprint")
        )
        field_name = signature_summary.get("field_name") or signature_summary.get("signature_field_name")
        signed_at_raw = signature_summary.get("signed_at_claimed")
        extra_raw = signature_summary.get("metadata") or {}
    else:
        fingerprint = getattr(signature_summary, "certificate_fingerprint", None) or getattr(
            signature_summary, "signer_fingerprint", None
        )
        field_name = getattr(signature_summary, "field_name", None) or getattr(
            signature_summary, "signature_field_name", None
        )
        signed_at_raw = getattr(signature_summary, "signed_at_claimed", None)
        extra_raw = getattr(signature_summary, "metadata", None) or {}

    if not isinstance(fingerprint, str) or not _HEX_FINGERPRINT_RE.match(fingerprint.strip()):
        raise InvalidInputError("signature_summary requires a valid certificate_fingerprint")
    fingerprint = fingerprint.strip().lower()

    if not isinstance(field_name, str) or not _FIELD_NAME_RE.match(field_name.strip()):
        raise InvalidInputError("signature_summary requires a valid field_name")
    field_name = field_name.strip()

    signed_at_claimed: datetime | None = None
    if signed_at_raw is not None:
        if isinstance(signed_at_raw, (datetime, str)):
            signed_at_claimed = parse_utc_datetime(signed_at_raw)
        else:
            raise InvalidInputError("signed_at_claimed must be an aware datetime or UTC ISO string")

    if not isinstance(extra_raw, dict):
        raise InvalidInputError("signature_summary metadata must be a dict")

    clean_extra: dict[str, Any] = {}
    for k, v in extra_raw.items():
        if not isinstance(k, str) or k.lower() in _FORBIDDEN_SUMMARY_KEYS:
            raise InvalidInputError("signature_summary metadata contains a forbidden key")
        if isinstance(v, (bytes, bytearray, memoryview)):
            raise InvalidInputError("signature_summary metadata must not contain raw bytes")
        if isinstance(v, str) and "BEGIN PRIVATE KEY" in v:
            raise InvalidInputError("signature_summary metadata must not contain private key material")
        if isinstance(v, (str, int, float, bool)) or v is None:
            clean_extra[k] = v[:256] if isinstance(v, str) else v
        else:
            raise InvalidInputError("signature_summary metadata values must be scalar JSON types")

    return fingerprint, field_name, signed_at_claimed, clean_extra


def _run_verify_callback(verify_callback: Callable[[bytes], Any], pdf_bytes: bytes) -> None:
    try:
        report = verify_callback(pdf_bytes)
    except SignatureInvalidError:
        raise
    except UnsupportedPdfError:
        raise
    except Exception as exc:
        raise SignatureInvalidError("Embedded PDF signature verification failed") from exc

    if isinstance(report, dict):
        if "integrity_ok" in report and "cryptographic_validity" in report:
            ok = bool(report["integrity_ok"]) and bool(report["cryptographic_validity"])
        elif "bottom_line" in report:
            ok = bool(report["bottom_line"])
        else:
            ok = False
    else:
        integrity_ok = getattr(report, "integrity_ok", None)
        crypto_valid = getattr(report, "cryptographic_validity", None)
        if integrity_ok is not None and crypto_valid is not None:
            ok = bool(integrity_ok) and bool(crypto_valid)
        else:
            ok = bool(getattr(report, "bottom_line", False))

    if not ok:
        raise SignatureInvalidError("Embedded PDF signature failed verification")


def _signed_filename(original_filename: str, ordinal: int) -> str:
    clean = storage.clean_filename(original_filename or "document.pdf")
    if clean.lower().endswith(".pdf"):
        stem = clean[:-4]
    else:
        stem = clean
    suffix = f"_signed_v{ordinal}.pdf"
    max_stem = max(1, 120 - len(suffix))
    return f"{stem[:max_stem]}{suffix}"


def _seal_version_object(
    owner: Any,
    muk: bytes,
    category: str,
    filename: str,
    mime: str,
    data: bytes,
) -> StoredObject:
    """Seal exact bytes using Assignment 1's vault DEK/MUK chain without altering bytes."""
    object_id = uuid.uuid4()
    aad = storage._aad(owner, object_id, category)
    sealed = sealing.seal(data, muk, aad)
    meta = keys.wrap_dek(
        muk,
        sealing.dump_json({"filename": filename, "mime": mime}),
        storage._aad(owner, object_id, category, "meta"),
    )
    obj = StoredObject(
        id=object_id,
        owner=owner,
        category=category,
        plain_size=len(data),
        wrapped_dek=sealed.wrapped_dek,
        digest=sealed.digest,
        meta=meta,
    )
    obj._skip_auto_version = True
    try:
        for cipher in ce.CIPHERS:
            storage._write_blob(obj, cipher, sealed.blobs[cipher])
        obj.save(force_insert=True)
    except Exception:
        storage._discard_files(obj)
        raise
    return obj


def save_signed_version(
    actor: Any,
    original_version_id: Any,
    pdf_bytes: bytes,
    signature_summary: Any,
    unlock_context: Any,
    *,
    verify_callback: Callable[[bytes], Any] | None = None,
    idempotency_key: str | None = None,
) -> VersionDTO:
    """Persist an exact signed PDF as a new encrypted immutable DocumentVersion.

    Preserves the original version untouched, uses a distinct fresh DEK wrapped
    under the owner's MUK, and stores exact signed bytes without modification.
    """
    _require_authenticated_actor(actor)

    clean_idem: str | None = None
    if idempotency_key is not None:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key.strip()) > 128:
            raise InvalidInputError("idempotency_key must be a non-empty string up to 128 characters")
        clean_idem = idempotency_key.strip()

    try:
        original = resolve_owned_version(actor, original_version_id)
    except NotFoundError:
        _emit_version_audit(
            actor=actor,
            event_type="SIGNED_VERSION_SAVE_FAILED",
            outcome="DENIED",
            reason_code="NOT_FOUND",
        )
        raise

    try:
        _validate_signed_pdf_bytes(pdf_bytes)
        fingerprint, field_name, signed_at_claimed, extra_meta = _parse_signature_summary(signature_summary)
    except Exception as exc:
        code = getattr(exc, "code", None)
        _emit_version_audit(
            actor=actor,
            event_type="SIGNED_VERSION_SAVE_FAILED",
            outcome="FAILED",
            reason_code=code.value if code is not None else "INVALID_INPUT",
            version_id=original.id,
        )
        raise

    muk = extract_muk(actor, unlock_context, required_scope="key_wrap")
    try:
        try:
            loaded_orig = storage.load_object(actor, muk, original.stored_object_id, cipher="aes")
        except storage.ObjectNotFound as exc:
            raise NotFoundError("Original document version not found") from exc
        except ce.IntegrityError as exc:
            raise IntegrityFailedError("Original document failed integrity verification") from exc

        if loaded_orig.mime != "application/pdf" or not loaded_orig.data.startswith(b"%PDF-"):
            _emit_version_audit(
                actor=actor,
                event_type="SIGNED_VERSION_SAVE_FAILED",
                outcome="FAILED",
                reason_code="UNSUPPORTED_PDF",
                version_id=original.id,
            )
            raise UnsupportedPdfError("Only PDF document versions can be signed")

        if verify_callback is not None:
            try:
                _run_verify_callback(verify_callback, pdf_bytes)
            except Exception as exc:
                code = getattr(exc, "code", None)
                _emit_version_audit(
                    actor=actor,
                    event_type="SIGNED_VERSION_SAVE_FAILED",
                    outcome="FAILED",
                    reason_code=code.value if code is not None else "SIGNATURE_INVALID",
                    version_id=original.id,
                )
                raise

        if clean_idem is not None:
            if DocumentVersion.objects.filter(
                owner_id=actor.pk,
                parent_version_id=original.id,
                idempotency_key=clean_idem,
            ).exists():
                _emit_version_audit(
                    actor=actor,
                    event_type="SIGNED_VERSION_SAVE_FAILED",
                    outcome="FAILED",
                    reason_code="CONFLICT",
                    version_id=original.id,
                )
                raise ConflictError("Duplicate signed version submission")

        sealed_obj: StoredObject | None = None
        new_version: DocumentVersion | None = None
        last_err: Exception | None = None
        for _attempt in range(3):
            sealed_obj = None
            try:
                with transaction.atomic():
                    qs = DocumentVersion.objects.filter(logical_document_id=original.logical_document_id)
                    if connection.features.has_select_for_update:
                        qs = qs.select_for_update()
                    max_ordinal = qs.aggregate(m=Max("ordinal"))["m"] or original.ordinal
                    next_ordinal = max_ordinal + 1

                    if clean_idem is not None and DocumentVersion.objects.filter(
                        owner_id=actor.pk,
                        parent_version_id=original.id,
                        idempotency_key=clean_idem,
                    ).exists():
                        raise ConflictError("Duplicate signed version submission")

                    signed_name = _signed_filename(loaded_orig.filename, next_ordinal)
                    sealed_obj = _seal_version_object(
                        actor,
                        muk,
                        original.category,
                        signed_name,
                        "application/pdf",
                        pdf_bytes,
                    )
                    new_version = DocumentVersion.objects.create(
                        logical_document_id=original.logical_document_id,
                        stored_object=sealed_obj,
                        owner=actor,
                        category=original.category,
                        ordinal=next_ordinal,
                        parent_version=original,
                        filename=signed_name,
                        content_type="application/pdf",
                        byte_length=len(pdf_bytes),
                        is_signed=True,
                        idempotency_key=clean_idem,
                    )
                    SignedVersionMetadata.objects.create(
                        version=new_version,
                        parent_version=original,
                        signer_fingerprint=fingerprint,
                        signature_field_name=field_name,
                        signed_at_claimed=signed_at_claimed,
                        summary_metadata=extra_meta,
                    )
                break
            except ConflictError:
                if sealed_obj is not None:
                    storage._discard_files(sealed_obj)
                raise
            except IntegrityError as exc:
                if sealed_obj is not None:
                    storage._discard_files(sealed_obj)
                last_err = exc
                if clean_idem is not None and DocumentVersion.objects.filter(
                    owner_id=actor.pk,
                    parent_version_id=original.id,
                    idempotency_key=clean_idem,
                ).exists():
                    raise ConflictError("Duplicate signed version submission") from exc
                continue
            except Exception:
                if sealed_obj is not None:
                    storage._discard_files(sealed_obj)
                raise
        else:
            raise ConflictError("Could not allocate version ordinal due to concurrent writes") from last_err

        assert new_version is not None
        new_version = DocumentVersion.objects.select_related("signed_metadata").get(pk=new_version.pk)
        _emit_version_audit(
            actor=actor,
            event_type="SIGNED_VERSION_SAVED",
            outcome="SUCCESS",
            version_id=new_version.id,
            metadata={
                "parent_version_id": str(original.id),
                "ordinal": new_version.ordinal,
                "field_name": field_name,
                "signer_fingerprint": fingerprint,
            },
        )
        return version_to_dto(new_version)
    finally:
        del muk


__all__ = [
    "MAX_SIGNED_PDF_BYTES",
    "register_version_for_stored_object",
    "sync_owner_versions",
    "resolve_owned_version",
    "version_to_dto",
    "list_owned_versions",
    "read_owned_version",
    "save_signed_version",
]
