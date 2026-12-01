"""Scoped metadata queries and dashboard selectors for P1 and service callers.

Selectors return only non-secret DTOs scoped to the authenticated actor.
Plaintext document bytes, wrapped keys, and private storage paths are never exposed.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from django.db.models import Q

from vault.models import DocumentVersion
from vault.versions import list_owned_versions, sync_owner_versions

from .errors import ForbiddenError, InvalidInputError, NotFoundError
from .models import (
    RecipientKeyImport,
    ShareAuditEvent,
    ShareGrant,
    SharedItem,
    ShareRequest,
)
from .permissions import (
    actor_is_authorized_officer_for_loan,
    require_authenticated_actor,
)
from .types import (
    AuditEventDTO,
    GrantDTO,
    RequestableVersionDTO,
    RequestDTO,
    RequestedItemDTO,
    SharedItemDTO,
    canonical_utc_iso,
    normalize_id,
    parse_uuid,
    resolve_now,
)


def _request_to_dto(req: ShareRequest) -> RequestDTO:
    items = tuple(
        RequestedItemDTO(
            version_id=str(ri.original_version_id),
            logical_document_id=str(ri.original_version.logical_document_id),
            category=ri.original_version.category,
            ordinal=ri.original_version.ordinal,
            is_signed=ri.original_version.is_signed,
            byte_length=ri.original_version.byte_length,
        )
        for ri in req.requested_items.select_related("original_version").order_by(
            "original_version__logical_document_id", "original_version__ordinal"
        )
    )
    return RequestDTO(
        request_id=str(req.id),
        borrower_id=str(req.borrower_id),
        requester_id=str(req.requester_id),
        loan_id=req.loan_id,
        reason=req.reason,
        state=req.state,
        created_at=canonical_utc_iso(req.created_at),
        decided_at=canonical_utc_iso(req.decided_at) if req.decided_at else None,
        decided_by_id=str(req.decided_by_id) if req.decided_by_id is not None else None,
        items=items,
    )


def _shared_item_to_dto(item: SharedItem) -> SharedItemDTO:
    return SharedItemDTO(
        shared_item_id=str(item.id),
        grant_id=str(item.grant_id),
        source_version_id=str(item.source_version_uid),
        filename=item.filename,
        content_type=item.content_type,
        category=item.category,
        byte_length=item.byte_length,
        is_signed=item.is_signed,
        created_at=canonical_utc_iso(item.created_at),
    )


def _grant_to_dto(grant: ShareGrant, *, now: datetime | None = None) -> GrantDTO:
    current_now = resolve_now(now)
    has_import = RecipientKeyImport.objects.filter(
        grant_id=grant.id,
        recipient_id=grant.recipient_id,
        recipient_key_id=grant.recipient_key_id,
    ).exists()
    items = tuple(
        _shared_item_to_dto(item)
        for item in grant.shared_items.all().order_by("created_at")
    )
    return GrantDTO(
        grant_id=str(grant.id),
        request_id=str(grant.request_id),
        loan_id=grant.request.loan_id,
        owner_id=str(grant.owner_id),
        recipient_id=str(grant.recipient_id),
        state=grant.state,
        effective_state=grant.effective_state(current_now),
        expires_at=canonical_utc_iso(grant.expires_at),
        recipient_key_id=grant.recipient_key_id,
        recipient_key_fingerprint=grant.recipient_key_fingerprint,
        has_key_import=has_import,
        envelope_issued=bool(grant.issued_envelope_json),
        created_at=canonical_utc_iso(grant.created_at),
        revoked_at=canonical_utc_iso(grant.revoked_at) if grant.revoked_at else None,
        items=items,
    )


def _audit_to_dto(event: ShareAuditEvent) -> AuditEventDTO:
    return AuditEventDTO(
        event_id=str(event.id),
        actor_id=str(event.actor_id) if event.actor_id is not None else None,
        event_type=event.event_type,
        outcome=event.outcome,
        reason_code=event.reason_code,
        request_id=str(event.request_id) if event.request_id else None,
        grant_id=str(event.grant_id) if event.grant_id else None,
        shared_item_id=str(event.shared_item_id) if event.shared_item_id else None,
        version_id=str(event.version_id) if event.version_id else None,
        metadata=dict(event.metadata or {}),
        created_at=canonical_utc_iso(event.created_at),
    )


def list_requestable_versions_for_officer(
    actor: Any,
    borrower_id: Any,
    loan_id: Any,
) -> list[RequestableVersionDTO]:
    """Return minimal requestable metadata for a borrower's documents on an assigned loan."""
    require_authenticated_actor(actor)
    norm_loan_id = normalize_id(loan_id, "loan_id")
    if not actor_is_authorized_officer_for_loan(actor, norm_loan_id, borrower_id):
        raise ForbiddenError("Not authorized to view requestable items for this loan")

    sync_owner_versions(borrower_id)
    versions = DocumentVersion.objects.filter(owner_id=borrower_id).order_by(
        "logical_document_id", "ordinal"
    )
    return [
        RequestableVersionDTO(
            version_id=str(v.id),
            logical_document_id=str(v.logical_document_id),
            category=v.category,
            category_label=v.get_category_display(),
            ordinal=v.ordinal,
            is_signed=v.is_signed,
            byte_length=v.byte_length,
            created_at=canonical_utc_iso(v.created_at),
        )
        for v in versions
    ]


def list_borrower_requests(actor: Any, *, state: str | None = None) -> list[RequestDTO]:
    require_authenticated_actor(actor)
    qs = ShareRequest.objects.filter(borrower_id=actor.pk).order_by("-created_at")
    if state is not None:
        qs = qs.filter(state=state)
    return [_request_to_dto(req) for req in qs]


def list_officer_requests(actor: Any, *, state: str | None = None) -> list[RequestDTO]:
    require_authenticated_actor(actor)
    qs = ShareRequest.objects.filter(requester_id=actor.pk).order_by("-created_at")
    if state is not None:
        qs = qs.filter(state=state)
    return [_request_to_dto(req) for req in qs]


def get_request_for_actor(actor: Any, request_id: Any) -> RequestDTO:
    require_authenticated_actor(actor)
    uid = parse_uuid(request_id, "request_id")
    req = ShareRequest.objects.filter(
        Q(borrower_id=actor.pk) | Q(requester_id=actor.pk),
        pk=uid,
    ).first()
    if req is None:
        raise NotFoundError("Share request not found")
    return _request_to_dto(req)


def list_owner_grants(
    actor: Any,
    *,
    include_inactive: bool = True,
    now: datetime | None = None,
) -> list[GrantDTO]:
    require_authenticated_actor(actor)
    current_now = resolve_now(now)
    qs = ShareGrant.objects.select_related("request").filter(owner_id=actor.pk).order_by("-created_at")
    if not include_inactive:
        qs = qs.filter(state=ShareGrant.ACTIVE, expires_at__gt=current_now)
    return [_grant_to_dto(g, now=current_now) for g in qs]


def list_recipient_grants(
    actor: Any,
    *,
    include_inactive: bool = True,
    now: datetime | None = None,
) -> list[GrantDTO]:
    require_authenticated_actor(actor)
    current_now = resolve_now(now)
    qs = ShareGrant.objects.select_related("request").filter(recipient_id=actor.pk).order_by("-created_at")
    if not include_inactive:
        qs = qs.filter(state=ShareGrant.ACTIVE, expires_at__gt=current_now)
    return [_grant_to_dto(g, now=current_now) for g in qs]


def get_grant_for_actor(
    actor: Any,
    grant_id: Any,
    *,
    now: datetime | None = None,
) -> GrantDTO:
    require_authenticated_actor(actor)
    uid = parse_uuid(grant_id, "grant_id")
    grant = (
        ShareGrant.objects.select_related("request")
        .filter(Q(owner_id=actor.pk) | Q(recipient_id=actor.pk), pk=uid)
        .first()
    )
    if grant is None:
        raise NotFoundError("Share grant not found")
    return _grant_to_dto(grant, now=now)


def list_grant_items_for_actor(
    actor: Any,
    grant_id: Any,
    *,
    now: datetime | None = None,
) -> list[SharedItemDTO]:
    require_authenticated_actor(actor)
    current_now = resolve_now(now)
    uid = parse_uuid(grant_id, "grant_id")
    grant = (
        ShareGrant.objects.select_related("request")
        .filter(Q(owner_id=actor.pk) | Q(recipient_id=actor.pk), pk=uid)
        .first()
    )
    if grant is None:
        raise NotFoundError("Share grant not found")

    if grant.recipient_id == actor.pk:
        if not actor_is_authorized_officer_for_loan(actor, grant.request.loan_id, grant.owner_id):
            raise ForbiddenError("Not authorized for this loan")
        if grant.effective_state(current_now) != ShareGrant.ACTIVE:
            return []

    return [_shared_item_to_dto(item) for item in grant.shared_items.all().order_by("created_at")]


def list_audit_events_for_actor(
    actor: Any,
    *,
    grant_id: Any | None = None,
    request_id: Any | None = None,
    limit: int = 100,
) -> list[AuditEventDTO]:
    """List audit events scoped strictly to resources involving actor."""
    require_authenticated_actor(actor)
    if isinstance(limit, bool):
        raise InvalidInputError("limit must be an integer")
    try:
        bounded_limit = max(1, min(int(limit), 500))
    except (ValueError, TypeError) as exc:
        raise InvalidInputError("limit must be an integer") from exc

    owned_request_ids = list(
        ShareRequest.objects.filter(Q(borrower_id=actor.pk) | Q(requester_id=actor.pk)).values_list("id", flat=True)
    )
    owned_grant_ids = list(
        ShareGrant.objects.filter(Q(owner_id=actor.pk) | Q(recipient_id=actor.pk)).values_list("id", flat=True)
    )
    qs = ShareAuditEvent.objects.filter(
        Q(actor_id=actor.pk)
        | Q(request_id__in=owned_request_ids)
        | Q(grant_id__in=owned_grant_ids)
    )
    if grant_id is not None:
        g_uid = parse_uuid(grant_id, "grant_id")
        if g_uid not in owned_grant_ids:
            raise NotFoundError("Share grant not found")
        qs = qs.filter(grant_id=g_uid)
    if request_id is not None:
        r_uid = parse_uuid(request_id, "request_id")
        if r_uid not in owned_request_ids:
            raise NotFoundError("Share request not found")
        qs = qs.filter(request_id=r_uid)
    return [_audit_to_dto(ev) for ev in qs.order_by("-created_at")[:bounded_limit]]


__all__ = [
    "list_owned_versions",
    "list_requestable_versions_for_officer",
    "list_borrower_requests",
    "list_officer_requests",
    "get_request_for_actor",
    "list_owner_grants",
    "list_recipient_grants",
    "get_grant_for_actor",
    "list_grant_items_for_actor",
    "list_audit_events_for_actor",
]
