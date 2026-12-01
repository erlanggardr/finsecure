"""Authorization predicates for lending officers, loan scope, and grant reads."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from django.conf import settings
from django.utils.module_loading import import_string

from .errors import ForbiddenError
from .models import LoanOfficerAssignment, RecipientKeyImport, ShareGrant, SharedItem, ShareRequest
from .types import normalize_id, resolve_now

OFFICER_GROUP_NAMES = ("lending_officer", "Lending Officer")
OFFICER_ROLE_VALUES = frozenset({"lending_officer", "officer"})


def is_authenticated_active(actor: Any) -> bool:
    return (
        actor is not None
        and bool(getattr(actor, "is_authenticated", False))
        and bool(getattr(actor, "is_active", False))
        and getattr(actor, "pk", None) is not None
    )


def require_authenticated_actor(actor: Any) -> None:
    if not is_authenticated_active(actor):
        raise ForbiddenError("Authenticated active user is required")


def is_lending_officer(actor: Any) -> bool:
    """Determine whether actor holds the lending-officer role.

    Supports P1's future CustomUser.role / is_lending_officer attributes as well
    as Django group membership or explicit model permission on Assignment 1's user.
    Superuser status alone does NOT bypass lending-officer assignment checks.
    """
    if not is_authenticated_active(actor):
        return False

    role = getattr(actor, "role", None)
    if isinstance(role, str) and role.strip():
        return role.strip().lower() in OFFICER_ROLE_VALUES

    flag = getattr(actor, "is_lending_officer", None)
    if isinstance(flag, bool):
        return flag

    if actor.groups.filter(name__in=OFFICER_GROUP_NAMES).exists():
        return True

    if actor.user_permissions.filter(
        content_type__app_label="sharing",
        codename="request_document_share",
    ).exists():
        return True

    return False


def actor_is_authorized_officer_for_loan(actor: Any, loan_id: Any, borrower_id: Any) -> bool:
    """Verify actor is an authorized lending officer assigned to borrower's loan."""
    if not is_lending_officer(actor):
        return False

    try:
        norm_loan_id = normalize_id(loan_id, "loan_id")
        norm_borrower_id = normalize_id(borrower_id, "borrower_id")
    except Exception:
        return False

    if normalize_id(actor.pk, "actor_id") == norm_borrower_id:
        return False

    norm_loan_id = LoanOfficerAssignment.submitted_loan_id(norm_loan_id, borrower_id)
    if norm_loan_id is None:
        return False

    policy_path = getattr(settings, "SHARING_LOAN_AUTH_POLICY", None)
    if policy_path:
        policy_fn = import_string(policy_path) if isinstance(policy_path, str) else policy_path
        return bool(policy_fn(actor, norm_loan_id, borrower_id))

    try:
        return LoanOfficerAssignment.objects.filter(
            loan_id=norm_loan_id,
            borrower_id=borrower_id,
            officer_id=actor.pk,
            is_active=True,
        ).exists()
    except (ValueError, TypeError):
        return False


def has_matching_import(actor: Any, grant: ShareGrant) -> bool:
    """Check whether actor has imported the matching wrapped SSK for grant."""
    if not is_authenticated_active(actor):
        return False
    return RecipientKeyImport.objects.filter(
        grant_id=grant.id,
        recipient_id=actor.pk,
        recipient_key_id=grant.recipient_key_id,
    ).exists()


def can_read(
    actor: Any,
    grant: ShareGrant,
    shared_item: SharedItem,
    now: datetime | None = None,
) -> bool:
    """Necessary (not sufficient) policy predicate for reading a shared document.

    Caller must still perform explicit unlock, SSK unwrap, AAD reconstruction,
    and AEAD authentication before returning plaintext bytes.
    """
    current_now = resolve_now(now)
    return (
        is_authenticated_active(actor)
        and actor.pk == grant.recipient_id
        and grant.request.state == ShareRequest.APPROVED
        and actor_is_authorized_officer_for_loan(actor, grant.request.loan_id, grant.owner_id)
        and grant.state == ShareGrant.ACTIVE
        and current_now < grant.expires_at
        and shared_item.grant_id == grant.id
        and has_matching_import(actor, grant)
    )


__all__ = [
    "OFFICER_GROUP_NAMES",
    "is_authenticated_active",
    "require_authenticated_actor",
    "is_lending_officer",
    "actor_is_authorized_officer_for_loan",
    "has_matching_import",
    "can_read",
]
