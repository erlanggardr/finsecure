"""Authorized service facade for Assignment 2 secure sharing and Assignment 3 versions.

Every operation enforces authentication, ownership/role policy, state-machine
invariants, cryptographic authentication, and append-only auditing server-side.
"""

from __future__ import annotations

import hmac
import uuid
from datetime import datetime, timedelta
from typing import Any, Iterable

from django.contrib.auth import get_user_model
from django.db import IntegrityError, connection, transaction

from vault.models import DocumentVersion, StoredObject
from vault.versions import (
    read_owned_version,
    register_version_for_stored_object,
    save_signed_version,
    sync_owner_versions,
)

from .audit import record_audit_event
from .crypto import get_crypto_backend
from .errors import (
    ConflictError,
    CryptoError,
    ExpiredError,
    ForbiddenError,
    IntegrityFailedError,
    InvalidInputError,
    KeyMismatchError,
    KeyNotFoundError,
    NotFoundError,
    RevokedError,
)
from .models import (
    RecipientKeyImport,
    RequestedItem,
    ShareAuditEvent,
    ShareGrant,
    SharedItem,
    ShareRequest,
)
from .permissions import (
    actor_is_authorized_officer_for_loan,
    require_authenticated_actor,
)
from .selectors import _grant_to_dto, _request_to_dto
from .storage import (
    MAX_GRANT_TOTAL_BYTES,
    MAX_SHARED_ITEM_BYTES,
    get_private_storage,
)
from .types import (
    DocumentBytes,
    GrantDTO,
    RequestDTO,
    canonical_utc_iso,
    extract_muk,
    normalize_id,
    parse_utc_datetime,
    parse_uuid,
    resolve_now,
)

MAX_REQUEST_ITEMS = 20
MAX_GRANT_ITEMS = 20
MAX_REASON_LENGTH = 500
MAX_GRANT_DURATION_DAYS = 365

WRAP_PURPOSE_OWNER = "share-key-owner"
WRAP_PURPOSE_RECIPIENT = "share-key-recipient"
KEY_PURPOSE_SHARING = "SHARING"


def _error_code_str(exc: Exception, fallback: str = "INVALID_INPUT") -> str:
    code = getattr(exc, "code", None)
    return code.value if code is not None else fallback


def _resolve_borrower_versions(borrower: Any, item_ids: Iterable[Any]) -> list[DocumentVersion]:
    """Resolve and validate every requested ID strictly within borrower's versions."""
    if item_ids is None or isinstance(item_ids, (str, bytes)):
        raise InvalidInputError("item_ids must be a non-empty sequence of version IDs")
    raw_list = list(item_ids)
    if not raw_list:
        raise InvalidInputError("At least one item must be requested")
    if len(raw_list) > MAX_REQUEST_ITEMS:
        raise InvalidInputError(f"Cannot request more than {MAX_REQUEST_ITEMS} items at once")

    parsed_uids: list[uuid.UUID] = []
    seen_input: set[uuid.UUID] = set()
    for raw_id in raw_list:
        uid = parse_uuid(raw_id, "item_id")
        if uid in seen_input:
            raise InvalidInputError("Duplicate item IDs are not allowed")
        seen_input.add(uid)
        parsed_uids.append(uid)

    sync_owner_versions(borrower)

    by_version_id = {
        v.id: v
        for v in DocumentVersion.objects.filter(owner_id=borrower.pk, id__in=parsed_uids)
    }
    unresolved = [uid for uid in parsed_uids if uid not in by_version_id]
    by_stored_id: dict[uuid.UUID, DocumentVersion] = {}
    if unresolved:
        by_stored_id = {
            v.stored_object_id: v
            for v in DocumentVersion.objects.filter(
                owner_id=borrower.pk,
                stored_object_id__in=unresolved,
            )
        }
        still_missing = [uid for uid in unresolved if uid not in by_stored_id]
        if still_missing:
            for obj in StoredObject.objects.filter(owner_id=borrower.pk, id__in=still_missing):
                by_stored_id[obj.id] = register_version_for_stored_object(obj)

    resolved: list[DocumentVersion] = []
    seen_versions: set[uuid.UUID] = set()
    for uid in parsed_uids:
        version = by_version_id.get(uid) or by_stored_id.get(uid)
        if version is None:
            # Generic message so callers cannot probe whether an ID exists for another user.
            raise NotFoundError("One or more requested items are unavailable")
        if version.id in seen_versions:
            raise InvalidInputError("Duplicate item IDs are not allowed")
        seen_versions.add(version.id)
        resolved.append(version)

    return resolved


def request_share(
    actor: Any,
    borrower_id: Any,
    item_ids: Iterable[Any],
    loan_id: Any,
    reason: str,
) -> RequestDTO:
    """Create a PENDING share request from an authorized lending officer."""
    require_authenticated_actor(actor)

    if not isinstance(reason, str) or not reason.strip():
        raise InvalidInputError("A non-empty reason is required")
    clean_reason = reason.strip()
    if len(clean_reason) > MAX_REASON_LENGTH:
        raise InvalidInputError(f"Reason must be at most {MAX_REASON_LENGTH} characters")

    norm_loan_id = normalize_id(loan_id, "loan_id")

    User = get_user_model()
    try:
        borrower = User.objects.filter(pk=borrower_id, is_active=True).first()
    except (ValueError, TypeError):
        borrower = None
    if (
        borrower is None
        or borrower.pk == actor.pk
        or not actor_is_authorized_officer_for_loan(actor, norm_loan_id, borrower.pk)
    ):
        record_audit_event(
            actor=actor,
            event_type="SHARE_REQUEST_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            metadata={"loan_id": norm_loan_id},
        )
        raise ForbiddenError("Not authorized to request documents for this loan")

    try:
        versions = _resolve_borrower_versions(borrower, item_ids)
    except CryptoError as exc:
        record_audit_event(
            actor=actor,
            event_type="SHARE_REQUEST_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code=_error_code_str(exc),
            metadata={"loan_id": norm_loan_id},
        )
        raise

    with transaction.atomic():
        req = ShareRequest.objects.create(
            borrower=borrower,
            requester=actor,
            loan_id=norm_loan_id,
            reason=clean_reason,
            state=ShareRequest.PENDING,
        )
        RequestedItem.objects.bulk_create(
            [RequestedItem(request=req, original_version=v) for v in versions]
        )

    record_audit_event(
        actor=actor,
        event_type="SHARE_REQUEST_CREATED",
        outcome=ShareAuditEvent.OUTCOME_SUCCESS,
        request_id=req.id,
        metadata={
            "loan_id": norm_loan_id,
            "borrower_id": str(borrower.pk),
            "requested_version_ids": [str(v.id) for v in versions],
        },
    )
    return _request_to_dto(req)


def cancel_share_request(
    actor: Any,
    request_id: Any,
    *,
    now: datetime | None = None,
) -> RequestDTO:
    """Allow the requesting officer to cancel their own PENDING share request."""
    require_authenticated_actor(actor)
    current_now = resolve_now(now)
    uid = parse_uuid(request_id, "request_id")

    req = ShareRequest.objects.filter(pk=uid).first()
    if req is None:
        raise NotFoundError("Share request not found")
    if req.requester_id != actor.pk:
        record_audit_event(
            actor=actor,
            event_type="SHARE_REQUEST_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            request_id=req.id,
        )
        raise ForbiddenError("Only the requesting officer can cancel this request")

    with transaction.atomic():
        qs = ShareRequest.objects.filter(pk=req.pk, requester_id=actor.pk, state=ShareRequest.PENDING)
        if connection.features.has_select_for_update:
            qs = qs.select_for_update()
            list(qs)
        updated = ShareRequest.objects.filter(
            pk=req.pk,
            requester_id=actor.pk,
            state=ShareRequest.PENDING,
        ).update(
            state=ShareRequest.CANCELLED,
            decided_at=current_now,
            decided_by=actor,
        )
        if updated != 1:
            raise ConflictError("Share request has already been decided")

    req.refresh_from_db()
    record_audit_event(
        actor=actor,
        event_type="SHARE_REQUEST_CANCELLED",
        outcome=ShareAuditEvent.OUTCOME_SUCCESS,
        request_id=req.id,
    )
    return _request_to_dto(req)


def decide_share(
    actor: Any,
    request_id: Any,
    decision: str,
    approved_version_ids: Iterable[Any] | None,
    expires_at: datetime | str | None,
    unlock_context: Any,
    *,
    now: datetime | None = None,
) -> GrantDTO | None:
    """Owner approves a subset of requested immutable versions or rejects the request."""
    require_authenticated_actor(actor)
    current_now = resolve_now(now)

    if not isinstance(decision, str):
        raise InvalidInputError("decision must be 'APPROVE' or 'REJECT'")
    norm_decision = decision.strip().upper()
    if norm_decision not in ("APPROVE", "REJECT"):
        raise InvalidInputError("decision must be 'APPROVE' or 'REJECT'")

    req_uid = parse_uuid(request_id, "request_id")
    req = ShareRequest.objects.select_related("borrower", "requester").filter(pk=req_uid).first()
    if req is None:
        raise NotFoundError("Share request not found")

    if req.borrower_id != actor.pk:
        record_audit_event(
            actor=actor,
            event_type="SHARE_DECISION_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            request_id=req.id,
        )
        raise ForbiddenError("Only the borrower who owns these documents can decide this request")

    if req.state != ShareRequest.PENDING:
        record_audit_event(
            actor=actor,
            event_type="SHARE_DECISION_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="CONFLICT",
            request_id=req.id,
        )
        raise ConflictError("Share request has already been decided")

    if norm_decision == "REJECT":
        with transaction.atomic():
            if connection.features.has_select_for_update:
                list(ShareRequest.objects.select_for_update().filter(pk=req.pk))
            updated = ShareRequest.objects.filter(
                pk=req.pk,
                borrower_id=actor.pk,
                state=ShareRequest.PENDING,
            ).update(
                state=ShareRequest.REJECTED,
                decided_at=current_now,
                decided_by=actor,
            )
            if updated != 1:
                raise ConflictError("Share request was already decided concurrently")

        record_audit_event(
            actor=actor,
            event_type="SHARE_DECISION_REJECTED",
            outcome=ShareAuditEvent.OUTCOME_SUCCESS,
            request_id=req.id,
        )
        return None

    # APPROVE path
    if approved_version_ids is None or isinstance(approved_version_ids, (str, bytes)):
        raise InvalidInputError("Approval requires at least one approved version ID")
    raw_approved = list(approved_version_ids)
    if not raw_approved:
        raise InvalidInputError("Approval requires at least one approved version ID")
    if len(raw_approved) > MAX_GRANT_ITEMS:
        raise InvalidInputError(f"Cannot approve more than {MAX_GRANT_ITEMS} items in one grant")

    approved_uids: list[uuid.UUID] = []
    seen_approved: set[uuid.UUID] = set()
    for raw_vid in raw_approved:
        vid = parse_uuid(raw_vid, "approved_version_id")
        if vid in seen_approved:
            raise InvalidInputError("Duplicate approved_version_ids are not allowed")
        seen_approved.add(vid)
        approved_uids.append(vid)

    if expires_at is None:
        raise InvalidInputError("expires_at is required when approving a share request")
    expires_dt = parse_utc_datetime(expires_at)
    if expires_dt <= current_now:
        raise InvalidInputError("expires_at must be in the future")
    if expires_dt > current_now + timedelta(days=MAX_GRANT_DURATION_DAYS):
        raise InvalidInputError(f"Grant expiry cannot exceed {MAX_GRANT_DURATION_DAYS} days")

    # Verify vault is unlocked for owner before doing work.
    muk_check = extract_muk(actor, unlock_context, required_scope="key_wrap")
    del muk_check

    if not actor_is_authorized_officer_for_loan(req.requester, req.loan_id, actor.pk):
        record_audit_event(
            actor=actor,
            event_type="SHARE_DECISION_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            request_id=req.id,
        )
        raise ForbiddenError("Requesting officer is no longer authorized for this loan")

    requested_map = {
        ri.original_version_id: ri.original_version
        for ri in req.requested_items.select_related("original_version").all()
    }
    approved_versions: list[DocumentVersion] = []
    for vid in approved_uids:
        version = requested_map.get(vid)
        if version is None:
            raise InvalidInputError("Approved version must be part of the share request")
        if version.owner_id != actor.pk:
            raise ForbiddenError("Cannot approve a document version you do not own")
        approved_versions.append(version)

    # Estimate bounds before decrypting owner vault objects.
    total_bytes = 0
    for version in approved_versions:
        if version.byte_length <= 0 or version.byte_length > MAX_SHARED_ITEM_BYTES:
            raise InvalidInputError("Requested document exceeds maximum shareable item size")
        total_bytes += version.byte_length
    if total_bytes > MAX_GRANT_TOTAL_BYTES:
        raise InvalidInputError("Approved items exceed maximum total share size per grant")

    backend = get_crypto_backend()
    pub_ref = backend.get_active_public_key(req.requester_id, KEY_PURPOSE_SHARING)
    if str(pub_ref.user_id) != str(req.requester_id) or str(pub_ref.purpose) != KEY_PURPOSE_SHARING:
        raise KeyMismatchError("Recipient sharing public key mismatch")
    if str(pub_ref.status) != "ACTIVE":
        raise RevokedError("Recipient sharing public key is not active")

    store = get_private_storage()
    grant_id = uuid.uuid4()
    staged_refs: list[str] = []
    staged_rows: list[SharedItem] = []
    ssk: bytes | None = None

    try:
        # Perform expensive crypto and private staging outside DB transaction lock.
        ssk = backend.generate_share_key()
        owner_wrap_aad = backend.build_share_key_wrap_aad(grant_id, actor.pk, "owner")
        owner_wrapped_blob = backend.wrap_for_user(
            actor.pk,
            WRAP_PURPOSE_OWNER,
            ssk,
            unlock_context,
            owner_wrap_aad,
        )

        used_nonces: set[bytes] = set()
        for version in approved_versions:
            doc = read_owned_version(actor, version.id, unlock_context)
            if len(doc.data) != version.byte_length or len(doc.data) > MAX_SHARED_ITEM_BYTES:
                raise IntegrityFailedError("Decrypted version length does not match recorded metadata")

            shared_item_id = uuid.uuid4()
            doc_aad = backend.build_shared_document_aad(
                grant_id,
                version.id,
                shared_item_id,
                req.requester_id,
                algorithm_version=1,
            )
            aead_blob = backend.encrypt_aead(ssk, doc.data, doc_aad)
            if aead_blob.nonce in used_nonces:
                raise IntegrityFailedError("Duplicate AEAD nonce detected within grant")
            used_nonces.add(aead_blob.nonce)

            storage_ref = store.stage(grant_id, shared_item_id, aead_blob.ciphertext_and_tag)
            staged_refs.append(storage_ref)

            staged_rows.append(
                SharedItem(
                    id=shared_item_id,
                    grant_id=grant_id,
                    source_version=version,
                    source_version_uid=version.id,
                    storage_ref=storage_ref,
                    nonce=aead_blob.nonce,
                    algorithm_version=aead_blob.version,
                    algorithm=aead_blob.algorithm,
                    ciphertext_length=len(aead_blob.ciphertext_and_tag),
                    byte_length=len(doc.data),
                    filename=doc.filename,
                    content_type=doc.content_type,
                    category=version.category,
                    is_signed=version.is_signed,
                )
            )
        ssk = None

        # Atomic publication: recheck exact PENDING state, loan policy, and versions.
        with transaction.atomic():
            if connection.features.has_select_for_update:
                list(ShareRequest.objects.select_for_update().filter(pk=req.pk))

            if not actor_is_authorized_officer_for_loan(req.requester, req.loan_id, actor.pk):
                raise ForbiddenError("Requesting officer is no longer authorized for this loan")

            still_owned = DocumentVersion.objects.filter(
                owner_id=actor.pk,
                id__in=[v.id for v in approved_versions],
            ).count()
            if still_owned != len(approved_versions):
                raise ConflictError("One or more approved document versions are no longer available")

            updated = ShareRequest.objects.filter(
                pk=req.pk,
                borrower_id=actor.pk,
                state=ShareRequest.PENDING,
            ).update(
                state=ShareRequest.APPROVED,
                decided_at=current_now,
                decided_by=actor,
            )
            if updated != 1:
                raise ConflictError("Share request was already decided concurrently")

            grant = ShareGrant.objects.create(
                id=grant_id,
                request=req,
                owner=actor,
                recipient=req.requester,
                state=ShareGrant.ACTIVE,
                expires_at=expires_dt,
                owner_wrapped_ssk=owner_wrapped_blob.to_json(),
                recipient_key_id=str(pub_ref.key_id),
                recipient_key_fingerprint=pub_ref.fingerprint,
                recipient_public_pem=pub_ref.public_pem,
            )
            SharedItem.objects.bulk_create(staged_rows)
    except Exception as exc:
        ssk = None
        for ref in staged_refs:
            store.delete(ref)
        if isinstance(exc, IntegrityError):
            record_audit_event(
                actor=actor,
                event_type="SHARE_DECISION_DENIED",
                outcome=ShareAuditEvent.OUTCOME_FAILED,
                reason_code="CONFLICT",
                request_id=req.id,
            )
            raise ConflictError("Share request was already decided concurrently") from exc
        record_audit_event(
            actor=actor,
            event_type="SHARE_DECISION_DENIED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code=_error_code_str(exc, "FAILED"),
            request_id=req.id,
        )
        raise
    finally:
        ssk = None

    record_audit_event(
        actor=actor,
        event_type="SHARE_DECISION_APPROVED",
        outcome=ShareAuditEvent.OUTCOME_SUCCESS,
        request_id=req.id,
        grant_id=grant.id,
        metadata={
            "approved_version_ids": [str(v.id) for v in approved_versions],
            "expires_at": canonical_utc_iso(expires_dt),
            "recipient_id": str(req.requester_id),
            "recipient_key_id": str(pub_ref.key_id),
        },
    )
    grant = ShareGrant.objects.select_related("request").get(pk=grant.pk)
    return _grant_to_dto(grant, now=current_now)


def export_envelope(
    actor: Any,
    grant_id: Any,
    unlock_context: Any,
    *,
    now: datetime | None = None,
) -> Any:
    """Export the stable RSA-OAEP encrypted key envelope for an active grant (owner only)."""
    require_authenticated_actor(actor)
    current_now = resolve_now(now)
    g_uid = parse_uuid(grant_id, "grant_id")

    grant = ShareGrant.objects.select_related("request").filter(pk=g_uid).first()
    if grant is None:
        raise NotFoundError("Share grant not found")

    if grant.owner_id != actor.pk:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_EXPORT_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            grant_id=grant.id,
        )
        raise ForbiddenError("Only the grant owner can export the key envelope")

    if grant.request.state != ShareRequest.APPROVED:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_EXPORT_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            grant_id=grant.id,
        )
        raise ForbiddenError("Grant request is not approved")

    if grant.state != ShareGrant.ACTIVE:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_EXPORT_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="REVOKED",
            grant_id=grant.id,
        )
        raise RevokedError("Cannot export envelope for a revoked grant")

    if current_now >= grant.expires_at:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_EXPORT_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="EXPIRED",
            grant_id=grant.id,
        )
        raise ExpiredError("Cannot export envelope for an expired grant")

    backend = get_crypto_backend()
    owner_wrap_aad = backend.build_share_key_wrap_aad(grant.id, actor.pk, "owner")
    owner_wrapped = backend.parse_wrapped_blob(grant.owner_wrapped_ssk)
    ssk: bytes | None = None
    try:
        # Always verify owner can unwrap their wrapped SSK under current unlock_context.
        ssk = backend.unwrap_for_user(
            actor.pk,
            WRAP_PURPOSE_OWNER,
            owner_wrapped,
            unlock_context,
            owner_wrap_aad,
        )

        if grant.issued_envelope_json:
            env = backend.parse_envelope(grant.issued_envelope_json)
            if not hmac.compare_digest(env.sha256_digest(), grant.issued_envelope_sha256):
                raise IntegrityFailedError("Stored issued envelope digest mismatch")
            record_audit_event(
                actor=actor,
                event_type="ENVELOPE_EXPORTED",
                outcome=ShareAuditEvent.OUTCOME_SUCCESS,
                grant_id=grant.id,
                metadata={"reissued": False, "recipient_key_id": grant.recipient_key_id},
            )
            return env

        pub_ref = backend.get_public_key_by_id(
            grant.recipient_key_id,
            expected_user_id=grant.recipient_id,
            expected_purpose=KEY_PURPOSE_SHARING,
            allow_retired=False,
        )
        if (
            not hmac.compare_digest(pub_ref.fingerprint, grant.recipient_key_fingerprint)
            or pub_ref.public_pem != grant.recipient_public_pem
        ):
            raise IntegrityFailedError("Pinned recipient public key does not match registry")

        env = backend.make_envelope(
            ssk,
            pub_ref,
            grant.id,
            grant.owner_id,
            grant.recipient_id,
            grant.expires_at,
            now=current_now,
        )
    except CryptoError as exc:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_EXPORT_DENIED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code=_error_code_str(exc),
            grant_id=grant.id,
        )
        raise
    finally:
        ssk = None

    env_json = env.to_json()
    env_sha = env.sha256_digest()

    with transaction.atomic():
        if connection.features.has_select_for_update:
            list(ShareGrant.objects.select_for_update().filter(pk=grant.pk))
        updated = ShareGrant.objects.filter(
            pk=grant.pk,
            owner_id=actor.pk,
            state=ShareGrant.ACTIVE,
            issued_envelope_json="",
        ).update(
            issued_envelope_json=env_json,
            issued_envelope_sha256=env_sha,
            envelope_issued_at=current_now,
        )
        if updated != 1:
            refreshed = ShareGrant.objects.get(pk=grant.pk)
            if refreshed.state != ShareGrant.ACTIVE:
                raise RevokedError("Grant was revoked before envelope export completed")
            if refreshed.issued_envelope_json:
                env = backend.parse_envelope(refreshed.issued_envelope_json)

    record_audit_event(
        actor=actor,
        event_type="ENVELOPE_EXPORTED",
        outcome=ShareAuditEvent.OUTCOME_SUCCESS,
        grant_id=grant.id,
        metadata={"reissued": True, "recipient_key_id": grant.recipient_key_id},
    )
    return env


def _verify_candidate_ssk_authenticates_grant(
    backend: Any,
    grant: ShareGrant,
    recipient_id: Any,
    candidate_ssk: bytes,
) -> None:
    """Confirm the unwrapped SSK genuinely decrypts an approved item of this grant."""
    sample_item = grant.shared_items.order_by("created_at").first()
    if sample_item is None:
        raise IntegrityFailedError("Grant has no shared items to verify key against")
    store = get_private_storage()
    ciphertext_and_tag = store.read(
        sample_item.storage_ref,
        expected_length=sample_item.ciphertext_length,
    )
    aad = backend.build_shared_document_aad(
        grant.id,
        sample_item.source_version_uid,
        sample_item.id,
        recipient_id,
        algorithm_version=sample_item.algorithm_version,
    )
    blob = backend.make_aead_blob(
        version=sample_item.algorithm_version,
        algorithm=sample_item.algorithm,
        nonce=bytes(sample_item.nonce),
        ciphertext_and_tag=ciphertext_and_tag,
    )
    plaintext = backend.decrypt_aead(candidate_ssk, blob, aad)
    if len(plaintext) != sample_item.byte_length:
        raise IntegrityFailedError("Candidate key failed item length verification")
    del plaintext


def import_envelope(
    actor: Any,
    envelope: Any,
    unlock_context: Any,
    *,
    now: datetime | None = None,
) -> GrantDTO:
    """Validate and import an encrypted RSA-OAEP key envelope for the recipient."""
    require_authenticated_actor(actor)
    current_now = resolve_now(now)
    backend = get_crypto_backend()

    try:
        env = backend.parse_envelope(envelope)
    except CryptoError as exc:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code=_error_code_str(exc),
        )
        raise

    try:
        g_uid = parse_uuid(env.grant_id, "grant_id")
    except CryptoError as exc:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code=_error_code_str(exc),
        )
        raise

    grant = ShareGrant.objects.select_related("request").filter(pk=g_uid).first()
    if grant is None:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="NOT_FOUND",
            grant_id=g_uid,
        )
        raise NotFoundError("Share grant not found")

    if grant.recipient_id != actor.pk or env.recipient_id != str(actor.pk):
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            grant_id=grant.id,
        )
        raise ForbiddenError("Envelope is not intended for this recipient")

    if not actor_is_authorized_officer_for_loan(actor, grant.request.loan_id, grant.owner_id):
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            grant_id=grant.id,
        )
        raise ForbiddenError("Not authorized for this loan")

    if grant.request.state != ShareRequest.APPROVED:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            grant_id=grant.id,
        )
        raise ForbiddenError("Grant request is not approved")

    if grant.state != ShareGrant.ACTIVE:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="REVOKED",
            grant_id=grant.id,
        )
        raise RevokedError("Cannot import envelope for a revoked grant")

    if current_now >= grant.expires_at:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="EXPIRED",
            grant_id=grant.id,
        )
        raise ExpiredError("Cannot import envelope for an expired grant")

    # Authoritative header checks against DB ShareGrant metadata.
    if env.owner_id != str(grant.owner_id):
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code="KEY_MISMATCH",
            grant_id=grant.id,
        )
        raise KeyMismatchError("Envelope owner does not match grant")

    if env.recipient_key_id != grant.recipient_key_id:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code="KEY_MISMATCH",
            grant_id=grant.id,
        )
        raise KeyMismatchError("Envelope key ID does not match grant recipient key")

    if env.expires_at != canonical_utc_iso(grant.expires_at):
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code="KEY_MISMATCH",
            grant_id=grant.id,
        )
        raise KeyMismatchError("Envelope expiry does not match grant expiry")

    env_sha = env.sha256_digest()
    if grant.issued_envelope_sha256 and not hmac.compare_digest(env_sha, grant.issued_envelope_sha256):
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code="INTEGRITY_FAILED",
            grant_id=grant.id,
        )
        raise IntegrityFailedError("Envelope digest does not match issued grant envelope")

    ssk: bytes | None = None
    try:
        with backend.unlock_private_key(
            actor.pk,
            grant.recipient_key_id,
            KEY_PURPOSE_SHARING,
            unlock_context,
        ) as priv_handle:
            ssk = backend.open_envelope(
                env,
                priv_handle,
                expected_grant_id=grant.id,
                expected_recipient_id=actor.pk,
                expected_owner_id=grant.owner_id,
                expected_expires_at=grant.expires_at,
                expected_envelope_sha256=grant.issued_envelope_sha256 or None,
                now=current_now,
            )

        _verify_candidate_ssk_authenticates_grant(backend, grant, actor.pk, ssk)

        rec_wrap_aad = backend.build_share_key_wrap_aad(grant.id, actor.pk, "recipient")
        rec_wrapped_blob = backend.wrap_for_user(
            actor.pk,
            WRAP_PURPOSE_RECIPIENT,
            ssk,
            unlock_context,
            rec_wrap_aad,
        )
    except CryptoError as exc:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code=_error_code_str(exc),
            grant_id=grant.id,
        )
        raise
    finally:
        ssk = None

    idempotent = False
    try:
        with transaction.atomic():
            qs = ShareGrant.objects.filter(pk=grant.pk)
            if connection.features.has_select_for_update:
                qs = qs.select_for_update()
            locked_grant = qs.get()
            if locked_grant.state != ShareGrant.ACTIVE:
                raise RevokedError("Grant was revoked before envelope import completed")
            if current_now >= locked_grant.expires_at:
                raise ExpiredError("Grant expired before envelope import completed")

            existing = RecipientKeyImport.objects.filter(
                grant_id=locked_grant.id,
                recipient_id=actor.pk,
            ).first()
            if existing is not None:
                if hmac.compare_digest(existing.envelope_sha256, env_sha):
                    idempotent = True
                else:
                    raise ConflictError("A different key envelope has already been imported for this grant")
            else:
                RecipientKeyImport.objects.create(
                    grant=locked_grant,
                    recipient=actor,
                    recipient_key_id=locked_grant.recipient_key_id,
                    envelope_sha256=env_sha,
                    recipient_wrapped_ssk=rec_wrapped_blob.to_json(),
                )
    except CryptoError as exc:
        record_audit_event(
            actor=actor,
            event_type="ENVELOPE_IMPORT_FAILED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code=_error_code_str(exc),
            grant_id=grant.id,
        )
        raise
    except IntegrityError as exc:
        existing = RecipientKeyImport.objects.filter(grant_id=grant.id, recipient_id=actor.pk).first()
        if existing is not None and hmac.compare_digest(existing.envelope_sha256, env_sha):
            idempotent = True
        else:
            record_audit_event(
                actor=actor,
                event_type="ENVELOPE_IMPORT_FAILED",
                outcome=ShareAuditEvent.OUTCOME_FAILED,
                reason_code="CONFLICT",
                grant_id=grant.id,
            )
            raise ConflictError("A different key envelope has already been imported for this grant") from exc

    record_audit_event(
        actor=actor,
        event_type="ENVELOPE_IMPORTED",
        outcome=ShareAuditEvent.OUTCOME_SUCCESS,
        grant_id=grant.id,
        metadata={"recipient_key_id": grant.recipient_key_id, "idempotent": idempotent},
    )
    grant = ShareGrant.objects.select_related("request").get(pk=grant.pk)
    return _grant_to_dto(grant, now=current_now)


def get_shared_document(
    actor: Any,
    grant_id: Any,
    shared_item_id: Any,
    unlock_context: Any,
    *,
    now: datetime | None = None,
) -> DocumentBytes:
    """Authorize, authenticate, and decrypt one shared item copy for the recipient."""
    require_authenticated_actor(actor)
    current_now = resolve_now(now)
    g_uid = parse_uuid(grant_id, "grant_id")
    item_uid = parse_uuid(shared_item_id, "shared_item_id")

    # Scoped lookup: foreign/non-existent grant or item IDs fail uniformly with NOT_FOUND.
    grant = (
        ShareGrant.objects.select_related("request")
        .filter(pk=g_uid, recipient_id=actor.pk)
        .first()
    )
    if grant is None:
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="NOT_FOUND",
            grant_id=g_uid,
            shared_item_id=item_uid,
        )
        raise NotFoundError("Shared document not found")

    item = SharedItem.objects.filter(pk=item_uid, grant_id=grant.id).first()
    if item is None:
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="NOT_FOUND",
            grant_id=grant.id,
            shared_item_id=item_uid,
        )
        raise NotFoundError("Shared document not found")

    if not actor_is_authorized_officer_for_loan(actor, grant.request.loan_id, grant.owner_id):
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            grant_id=grant.id,
            shared_item_id=item.id,
            version_id=item.source_version_uid,
        )
        raise ForbiddenError("Not authorized for this loan")

    if grant.request.state != ShareRequest.APPROVED:
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            grant_id=grant.id,
            shared_item_id=item.id,
        )
        raise ForbiddenError("Share request is not approved")

    if grant.state != ShareGrant.ACTIVE:
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="REVOKED",
            grant_id=grant.id,
            shared_item_id=item.id,
            version_id=item.source_version_uid,
        )
        raise RevokedError("Share grant has been revoked")

    if current_now >= grant.expires_at:
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="EXPIRED",
            grant_id=grant.id,
            shared_item_id=item.id,
            version_id=item.source_version_uid,
        )
        raise ExpiredError("Share grant has expired")

    key_import = RecipientKeyImport.objects.filter(
        grant_id=grant.id,
        recipient_id=actor.pk,
        recipient_key_id=grant.recipient_key_id,
    ).first()
    if key_import is None:
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="KEY_NOT_FOUND",
            grant_id=grant.id,
            shared_item_id=item.id,
            version_id=item.source_version_uid,
        )
        raise KeyNotFoundError("Grant key envelope has not been imported")

    backend = get_crypto_backend()
    store = get_private_storage()
    ssk: bytes | None = None
    try:
        rec_wrap_aad = backend.build_share_key_wrap_aad(grant.id, actor.pk, "recipient")
        rec_wrapped = backend.parse_wrapped_blob(key_import.recipient_wrapped_ssk)
        ssk = backend.unwrap_for_user(
            actor.pk,
            WRAP_PURPOSE_RECIPIENT,
            rec_wrapped,
            unlock_context,
            rec_wrap_aad,
        )

        # Reconstruct AAD exclusively from authoritative DB records.
        aad = backend.build_shared_document_aad(
            grant.id,
            item.source_version_uid,
            item.id,
            actor.pk,
            algorithm_version=item.algorithm_version,
        )
        ciphertext_and_tag = store.read(item.storage_ref, expected_length=item.ciphertext_length)
        aead_blob = backend.make_aead_blob(
            version=item.algorithm_version,
            algorithm=item.algorithm,
            nonce=bytes(item.nonce),
            ciphertext_and_tag=ciphertext_and_tag,
        )
        plaintext = backend.decrypt_aead(ssk, aead_blob, aad)
        if len(plaintext) != item.byte_length:
            raise IntegrityFailedError("Decrypted payload length does not match metadata")
    except IntegrityFailedError:
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_INTEGRITY_FAILED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code="INTEGRITY_FAILED",
            grant_id=grant.id,
            shared_item_id=item.id,
            version_id=item.source_version_uid,
        )
        raise
    except CryptoError as exc:
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_FAILED,
            reason_code=_error_code_str(exc),
            grant_id=grant.id,
            shared_item_id=item.id,
            version_id=item.source_version_uid,
        )
        raise
    finally:
        ssk = None

    # Recheck revocation, expiry, and loan authority near response finalization.
    final_now = resolve_now(now)
    fresh_grant = ShareGrant.objects.select_related("request").filter(pk=grant.pk).first()
    if fresh_grant is None or fresh_grant.state != ShareGrant.ACTIVE:
        del plaintext
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="REVOKED",
            grant_id=grant.id,
            shared_item_id=item.id,
            version_id=item.source_version_uid,
        )
        raise RevokedError("Share grant has been revoked")
    if final_now >= fresh_grant.expires_at:
        del plaintext
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="EXPIRED",
            grant_id=grant.id,
            shared_item_id=item.id,
            version_id=item.source_version_uid,
        )
        raise ExpiredError("Share grant has expired")
    if not actor_is_authorized_officer_for_loan(actor, fresh_grant.request.loan_id, fresh_grant.owner_id):
        del plaintext
        record_audit_event(
            actor=actor,
            event_type="SHARED_DOCUMENT_READ_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            grant_id=grant.id,
            shared_item_id=item.id,
            version_id=item.source_version_uid,
        )
        raise ForbiddenError("Not authorized for this loan")

    record_audit_event(
        actor=actor,
        event_type="SHARED_DOCUMENT_READ",
        outcome=ShareAuditEvent.OUTCOME_SUCCESS,
        grant_id=grant.id,
        shared_item_id=item.id,
        version_id=item.source_version_uid,
    )
    return DocumentBytes(
        version_id=str(item.source_version_uid),
        filename=item.filename,
        content_type=item.content_type,
        data=plaintext,
    )


def revoke_share(
    actor: Any,
    grant_id: Any,
    *,
    now: datetime | None = None,
) -> GrantDTO:
    """Owner revokes an approved grant, immediately halting subsequent access."""
    require_authenticated_actor(actor)
    current_now = resolve_now(now)
    g_uid = parse_uuid(grant_id, "grant_id")

    grant = ShareGrant.objects.select_related("request").filter(pk=g_uid).first()
    if grant is None:
        raise NotFoundError("Share grant not found")

    if grant.owner_id != actor.pk:
        record_audit_event(
            actor=actor,
            event_type="SHARE_GRANT_REVOKE_DENIED",
            outcome=ShareAuditEvent.OUTCOME_DENIED,
            reason_code="FORBIDDEN",
            grant_id=grant.id,
        )
        raise ForbiddenError("Only the grant owner can revoke this share grant")

    already_revoked = False
    with transaction.atomic():
        qs = ShareGrant.objects.filter(pk=grant.pk)
        if connection.features.has_select_for_update:
            qs = qs.select_for_update()
        locked = qs.get()
        if locked.state == ShareGrant.REVOKED:
            already_revoked = True
        else:
            ShareGrant.objects.filter(
                pk=grant.pk,
                owner_id=actor.pk,
                state=ShareGrant.ACTIVE,
            ).update(
                state=ShareGrant.REVOKED,
                revoked_at=current_now,
                revoked_by=actor,
            )

    record_audit_event(
        actor=actor,
        event_type="SHARE_GRANT_REVOKED",
        outcome=ShareAuditEvent.OUTCOME_SUCCESS,
        grant_id=grant.id,
        metadata={"already_revoked": already_revoked},
    )
    grant = ShareGrant.objects.select_related("request").get(pk=grant.pk)
    return _grant_to_dto(grant, now=current_now)


__all__ = [
    # Frozen P3 -> P1/P4 service API
    "request_share",
    "decide_share",
    "export_envelope",
    "import_envelope",
    "get_shared_document",
    "revoke_share",
    "read_owned_version",
    "save_signed_version",
    # Supporting lifecycle action
    "cancel_share_request",
]
