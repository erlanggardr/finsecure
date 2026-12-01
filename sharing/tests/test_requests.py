"""Tests for share request creation, authorization, cancellation, and metadata selectors (S1)."""

from __future__ import annotations

import uuid

from django.core.exceptions import ValidationError

from sharing.errors import ConflictError, ForbiddenError, InvalidInputError, NotFoundError
from sharing.models import LoanOfficerAssignment, ShareAuditEvent, ShareRequest
from sharing.selectors import (
    get_request_for_actor,
    list_borrower_requests,
    list_officer_requests,
    list_requestable_versions_for_officer,
)
from sharing.services import cancel_share_request, request_share

from .base import SharingTestCase


class ShareRequestTests(SharingTestCase):
    def test_authorized_officer_lists_and_requests_borrower_versions(self):
        requestable = list_requestable_versions_for_officer(self.bob, self.alice.pk, self.loan_id)
        returned_ids = {v.version_id for v in requestable}
        self.assertEqual(
            returned_ids,
            {str(self.alice_pdf1_ver.id), str(self.alice_pdf2_ver.id), str(self.alice_img_ver.id), self.loan_version_id},
        )
        # Ensure officer metadata does not expose sensitive fields or Dave's documents.
        self.assertNotIn(str(self.dave_pdf_ver.id), returned_ids)
        for item in requestable:
            self.assertFalse(hasattr(item, "data"))
            self.assertFalse(hasattr(item, "storage_ref"))

        req = request_share(
            self.bob,
            self.alice.pk,
            [self.alice_pdf1_ver.id, self.alice_img_ver.id],
            self.loan_id,
            "Verify income and identity for loan underwriting",
        )
        self.assertEqual(req.state, ShareRequest.PENDING)
        self.assertEqual(req.borrower_id, str(self.alice.pk))
        self.assertEqual(req.requester_id, str(self.bob.pk))
        self.assertEqual(len(req.items), 2)

        self.assertEqual(len(list_borrower_requests(self.alice, state=ShareRequest.PENDING)), 1)
        self.assertEqual(len(list_officer_requests(self.bob, state=ShareRequest.PENDING)), 1)
        self.assertEqual(get_request_for_actor(self.alice, req.request_id).request_id, req.request_id)
        self.assertEqual(get_request_for_actor(self.bob, req.request_id).request_id, req.request_id)
        # Third parties cannot view the request.
        with self.assertRaises(NotFoundError):
            get_request_for_actor(self.carol, req.request_id)
        with self.assertRaises(NotFoundError):
            get_request_for_actor(self.dave, req.request_id)

    def test_assignment_requires_a_submitted_loan_owned_by_the_borrower(self):
        for loan_id in ("invented", str(uuid.uuid4()), self.loan_id, str(self.dave_pdf_ver.stored_object_id)):
            with self.subTest(loan_id=loan_id), self.assertRaises(ValidationError):
                LoanOfficerAssignment.objects.create(loan_id=loan_id, borrower=self.dave, officer=self.bob)

        # Legacy rows or bulk operations cannot bypass the live loan check.
        bogus_id = str(uuid.uuid4())
        LoanOfficerAssignment.objects.bulk_create([
            LoanOfficerAssignment(loan_id=bogus_id, borrower=self.dave, officer=self.bob),
        ])
        with self.assertRaises(ForbiddenError):
            list_requestable_versions_for_officer(self.bob, self.dave.pk, bogus_id)

        self.alice.vault_objects.get(pk=self.loan_id).delete()
        with self.assertRaises(ForbiddenError):
            list_requestable_versions_for_officer(self.bob, self.alice.pk, self.loan_id)

    def test_s1_unauthorized_officer_or_borrower_cannot_list_or_request(self):
        # Unassigned officer Carol cannot inspect Alice's versions or create a request.
        with self.assertRaises(ForbiddenError):
            list_requestable_versions_for_officer(self.carol, self.alice.pk, self.loan_id)
        with self.assertRaises(ForbiddenError):
            request_share(self.carol, self.alice.pk, [self.alice_pdf1_ver.id], self.loan_id, "Snooping")

        # Non-officer Dave cannot request Alice's versions.
        with self.assertRaises(ForbiddenError):
            request_share(self.dave, self.alice.pk, [self.alice_pdf1_ver.id], self.loan_id, "Not an officer")

        # Borrower cannot self-request even if given an officer group.
        self.alice.groups.add(self.officer_group)
        with self.assertRaises(ForbiddenError):
            request_share(self.alice, self.alice.pk, [self.alice_pdf1_ver.id], self.loan_id, "Self request")

        # Officer Bob cannot request for an unassigned loan or foreign borrower Dave.
        with self.assertRaises(ForbiddenError):
            request_share(self.bob, self.alice.pk, [self.alice_pdf1_ver.id], str(uuid.uuid4()), "Wrong loan")
        with self.assertRaises(ForbiddenError):
            request_share(self.bob, self.dave.pk, [self.dave_pdf_ver.id], self.loan_id, "Wrong borrower")
        # Malformed non-numeric borrower_id fails cleanly with ForbiddenError instead of ORM ValueError.
        with self.assertRaises(ForbiddenError):
            request_share(self.bob, "not-a-user-id", [self.alice_pdf1_ver.id], self.loan_id, "Bad borrower")
        with self.assertRaises(ForbiddenError):
            list_requestable_versions_for_officer(self.bob, "not-a-user-id", self.loan_id)

        self.assertEqual(ShareRequest.objects.count(), 0)
        self.assertTrue(
            ShareAuditEvent.objects.filter(
                event_type="SHARE_REQUEST_DENIED", outcome=ShareAuditEvent.OUTCOME_DENIED
            ).exists()
        )

    def test_s1_foreign_or_nonexistent_version_rejected_generically(self):
        # Requesting Dave's version under Alice's loan fails with generic NotFoundError.
        with self.assertRaises(NotFoundError) as ctx_foreign:
            request_share(
                self.bob,
                self.alice.pk,
                [self.alice_pdf1_ver.id, self.dave_pdf_ver.id],
                self.loan_id,
                "Mixed foreign version",
            )
        with self.assertRaises(NotFoundError) as ctx_missing:
            request_share(
                self.bob,
                self.alice.pk,
                [uuid.uuid4()],
                self.loan_id,
                "Missing version",
            )
        # Error message must not distinguish between foreign and nonexistent IDs.
        self.assertEqual(ctx_foreign.exception.message, ctx_missing.exception.message)
        self.assertEqual(ShareRequest.objects.count(), 0)

    def test_invalid_inputs_rejected(self):
        with self.assertRaises(InvalidInputError):
            request_share(self.bob, self.alice.pk, [], self.loan_id, "Empty items")
        with self.assertRaises(InvalidInputError):
            request_share(
                self.bob,
                self.alice.pk,
                [self.alice_pdf1_ver.id, self.alice_pdf1_ver.id],
                self.loan_id,
                "Duplicate items",
            )
        with self.assertRaises(InvalidInputError):
            request_share(self.bob, self.alice.pk, [self.alice_pdf1_ver.id], self.loan_id, "   ")

    def test_requester_cancel_and_duplicate_cancel_conflict(self):
        req = request_share(self.bob, self.alice.pk, [self.alice_pdf1_ver.id], self.loan_id, "Initial")

        # Borrower or third party cannot cancel on behalf of requester.
        with self.assertRaises(ForbiddenError):
            cancel_share_request(self.alice, req.request_id, now=self.base_now)
        with self.assertRaises(ForbiddenError):
            cancel_share_request(self.carol, req.request_id, now=self.base_now)

        cancelled = cancel_share_request(self.bob, req.request_id, now=self.base_now)
        self.assertEqual(cancelled.state, ShareRequest.CANCELLED)

        with self.assertRaises(ConflictError):
            cancel_share_request(self.bob, req.request_id, now=self.base_now)
