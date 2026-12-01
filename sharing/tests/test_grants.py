"""Tests for borrower consent, subset approval, concurrency, storage, and fault rollback (S2-S6, S12)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.db import IntegrityError

from sharing.errors import (
    ConflictError,
    ForbiddenError,
    InvalidInputError,
    KeyNotFoundError,
    LockedError,
    NotFoundError,
)
from sharing.models import ShareGrant, SharedItem, ShareRequest
from sharing.services import (
    decide_share,
    export_envelope,
    get_shared_document,
    request_share,
    revoke_share,
)
from sharing.storage import PrivateCiphertextStorage, override_private_storage

from .base import SharingTestCase, SharingTransactionTestCase
from .crypto_fixtures import TestUnlockContext


class FailingStageStorage(PrivateCiphertextStorage):
    """Injects an I/O failure on the N-th staged item to test orphan cleanup (S12)."""

    def __init__(self, root, fail_on_call: int):
        super().__init__(root)
        self._fail_on_call = fail_on_call
        self._calls = 0

    def stage(self, grant_id, shared_item_id, ciphertext: bytes) -> str:
        self._calls += 1
        if self._calls == self._fail_on_call:
            raise OSError("Simulated disk full during ciphertext staging")
        return super().stage(grant_id, shared_item_id, ciphertext)


class GrantDecisionTests(SharingTestCase):
    def _create_pending_request(self):
        return request_share(
            self.bob,
            self.alice.pk,
            [self.alice_pdf1_ver.id, self.alice_pdf2_ver.id, self.alice_img_ver.id],
            self.loan_id,
            "Underwriting package",
        )

    def test_s3_subset_approval_encrypts_only_selected_versions(self):
        req = self._create_pending_request()
        # Alice approves only pdf1, excluding pdf2 and ktp image.
        grant = decide_share(
            self.alice,
            req.request_id,
            "APPROVE",
            [self.alice_pdf1_ver.id],
            self.default_expiry,
            self.alice_ctx,
            now=self.base_now,
        )
        self.assertIsNotNone(grant)
        self.assertEqual(grant.state, ShareGrant.ACTIVE)
        self.assertEqual(grant.effective_state, ShareGrant.ACTIVE)
        self.assertFalse(grant.has_key_import)
        self.assertEqual(len(grant.items), 1)
        self.assertEqual(grant.items[0].source_version_id, str(self.alice_pdf1_ver.id))
        self.assertEqual(grant.items[0].filename, "payslip.pdf")

        # S2: Officer cannot read before key import even after approval.
        with self.assertRaises(KeyNotFoundError):
            get_shared_document(
                self.bob, grant.grant_id, grant.items[0].shared_item_id, self.bob_ctx, now=self.base_now
            )

    def test_s2_reject_creates_no_grant_or_shared_items(self):
        req = self._create_pending_request()
        result = decide_share(
            self.alice,
            req.request_id,
            "REJECT",
            None,
            None,
            None,
            now=self.base_now,
        )
        self.assertIsNone(result)
        self.assertEqual(ShareRequest.objects.get(pk=req.request_id).state, ShareRequest.REJECTED)
        self.assertEqual(ShareGrant.objects.count(), 0)
        self.assertEqual(SharedItem.objects.count(), 0)

        # Cannot export or read for rejected/nonexistent grant.
        with self.assertRaises(NotFoundError):
            export_envelope(self.alice, uuid.uuid4(), self.alice_ctx, now=self.base_now)

    def test_s4_other_borrower_or_requester_cannot_approve_or_revoke(self):
        req = self._create_pending_request()

        # Requester Bob cannot self-approve.
        with self.assertRaises(ForbiddenError):
            decide_share(
                self.bob,
                req.request_id,
                "APPROVE",
                [self.alice_pdf1_ver.id],
                self.default_expiry,
                self.bob_ctx,
                now=self.base_now,
            )

        # Unrelated borrower Dave cannot approve or reject Alice's request.
        with self.assertRaises(ForbiddenError):
            decide_share(
                self.dave,
                req.request_id,
                "APPROVE",
                [self.alice_pdf1_ver.id],
                self.default_expiry,
                self.dave_ctx,
                now=self.base_now,
            )
        with self.assertRaises(ForbiddenError):
            decide_share(self.dave, req.request_id, "REJECT", None, None, None, now=self.base_now)

        # Alice approves legitimately; Dave and Bob cannot revoke Alice's grant.
        grant = decide_share(
            self.alice,
            req.request_id,
            "APPROVE",
            [self.alice_pdf1_ver.id],
            self.default_expiry,
            self.alice_ctx,
            now=self.base_now,
        )
        with self.assertRaises(ForbiddenError):
            revoke_share(self.dave, grant.grant_id, now=self.base_now)
        with self.assertRaises(ForbiddenError):
            revoke_share(self.bob, grant.grant_id, now=self.base_now)

    def test_s5_double_approval_and_approve_after_reject_fail(self):
        req = self._create_pending_request()
        grant = decide_share(
            self.alice,
            req.request_id,
            "APPROVE",
            [self.alice_pdf1_ver.id],
            self.default_expiry,
            self.alice_ctx,
            now=self.base_now,
        )
        self.assertIsNotNone(grant)

        with self.assertRaises(ConflictError):
            decide_share(
                self.alice,
                req.request_id,
                "APPROVE",
                [self.alice_pdf2_ver.id],
                self.default_expiry,
                self.alice_ctx,
                now=self.base_now,
            )
        with self.assertRaises(ConflictError):
            decide_share(self.alice, req.request_id, "REJECT", None, None, None, now=self.base_now)

        self.assertEqual(ShareGrant.objects.count(), 1)

    def test_s6_storage_and_db_contain_ciphertext_and_wrapped_keys_only(self):
        req = self._create_pending_request()
        grant_dto = decide_share(
            self.alice,
            req.request_id,
            "APPROVE",
            [self.alice_pdf1_ver.id, self.alice_img_ver.id],
            self.default_expiry,
            self.alice_ctx,
            now=self.base_now,
        )

        grant_row = ShareGrant.objects.get(pk=grant_dto.grant_id)
        # Wrapped SSK is JSON AEAD blob, never raw plaintext or 32-byte key.
        self.assertIn("ciphertext_and_tag", grant_row.owner_wrapped_ssk)
        self.assertIn("AES-256-GCM", grant_row.owner_wrapped_ssk)
        self.assertNotIn("Alice Payslip", grant_row.owner_wrapped_ssk)

        items = list(SharedItem.objects.filter(grant=grant_row))
        self.assertEqual(len(items), 2)
        # Unique 12-byte nonces per item within the grant.
        self.assertNotEqual(bytes(items[0].nonce), bytes(items[1].nonce))
        self.assertEqual(len(bytes(items[0].nonce)), 12)

        for item in items:
            blob_path = Path(self._tmpdir) / item.storage_ref
            self.assertTrue(blob_path.is_file())
            raw_on_disk = blob_path.read_bytes()
            self.assertNotIn(b"Alice Payslip", raw_on_disk)
            self.assertNotIn(b"%PDF-1.4", raw_on_disk)
            self.assertNotIn(b"\x89PNG\r\n\x1a\n", raw_on_disk)

    def test_approval_validation_rejects_past_expiry_unrequested_item_and_locked_context(self):
        req = request_share(self.bob, self.alice.pk, [self.alice_pdf1_ver.id], self.loan_id, "Single doc")

        # Past expiry rejected.
        with self.assertRaises(InvalidInputError):
            decide_share(
                self.alice,
                req.request_id,
                "APPROVE",
                [self.alice_pdf1_ver.id],
                self.base_now - timedelta(minutes=1),
                self.alice_ctx,
                now=self.base_now,
            )

        # Approving an unrequested version (pdf2) rejected.
        with self.assertRaises(InvalidInputError):
            decide_share(
                self.alice,
                req.request_id,
                "APPROVE",
                [self.alice_pdf2_ver.id],
                self.default_expiry,
                self.alice_ctx,
                now=self.base_now,
            )

        # Closed unlock context rejected.
        closed_ctx = TestUnlockContext(self.alice.pk, self.alice_muk)
        closed_ctx.close()
        with self.assertRaises(LockedError):
            decide_share(
                self.alice,
                req.request_id,
                "APPROVE",
                [self.alice_pdf1_ver.id],
                self.default_expiry,
                closed_ctx,
                now=self.base_now,
            )
        self.assertEqual(ShareRequest.objects.get(pk=req.request_id).state, ShareRequest.PENDING)


class GrantFaultAndConcurrencyTests(SharingTransactionTestCase):
    def test_s12_staging_failure_cleans_orphans_and_keeps_request_pending(self):
        req = request_share(
            self.bob,
            self.alice.pk,
            [self.alice_pdf1_ver.id, self.alice_pdf2_ver.id],
            self.loan_id,
            "Two docs",
        )
        faulty = FailingStageStorage(self._tmpdir, fail_on_call=2)
        with override_private_storage(faulty):
            with self.assertRaises(OSError):
                decide_share(
                    self.alice,
                    req.request_id,
                    "APPROVE",
                    [self.alice_pdf1_ver.id, self.alice_pdf2_ver.id],
                    self.default_expiry,
                    self.alice_ctx,
                    now=self.base_now,
                )

        # Request stays PENDING, no grant created, and first staged blob was cleaned up.
        self.assertEqual(ShareRequest.objects.get(pk=req.request_id).state, ShareRequest.PENDING)
        self.assertEqual(ShareGrant.objects.count(), 0)
        self.assertEqual(SharedItem.objects.count(), 0)
        remaining_blobs = list(Path(self._tmpdir).rglob("*.enc"))
        self.assertEqual(remaining_blobs, [])

    def test_s12_db_failure_cleans_staged_blobs(self):
        req = request_share(self.bob, self.alice.pk, [self.alice_pdf1_ver.id], self.loan_id, "DB fail test")
        with mock.patch.object(ShareGrant.objects, "create", side_effect=IntegrityError("Simulated DB failure")):
            with self.assertRaises(ConflictError):
                decide_share(
                    self.alice,
                    req.request_id,
                    "APPROVE",
                    [self.alice_pdf1_ver.id],
                    self.default_expiry,
                    self.alice_ctx,
                    now=self.base_now,
                )

        self.assertEqual(ShareRequest.objects.get(pk=req.request_id).state, ShareRequest.PENDING)
        self.assertEqual(ShareGrant.objects.count(), 0)
        remaining_blobs = list(Path(self._tmpdir).rglob("*.enc"))
        self.assertEqual(remaining_blobs, [])

    def test_s5_concurrent_decision_race_cleans_losing_staged_blobs(self):
        req = request_share(self.bob, self.alice.pk, [self.alice_pdf1_ver.id], self.loan_id, "Race test")
        original_stage = self.private_storage.stage

        def stage_with_interleaved_reject(grant_id, shared_item_id, ciphertext):
            ref = original_stage(grant_id, shared_item_id, ciphertext)
            # Simulate concurrent rejection winning between staging and DB commit.
            ShareRequest.objects.filter(pk=req.request_id, state=ShareRequest.PENDING).update(
                state=ShareRequest.REJECTED
            )
            return ref

        with mock.patch.object(self.private_storage, "stage", side_effect=stage_with_interleaved_reject):
            with self.assertRaises(ConflictError):
                decide_share(
                    self.alice,
                    req.request_id,
                    "APPROVE",
                    [self.alice_pdf1_ver.id],
                    self.default_expiry,
                    self.alice_ctx,
                    now=self.base_now,
                )

        self.assertEqual(ShareRequest.objects.get(pk=req.request_id).state, ShareRequest.REJECTED)
        self.assertEqual(ShareGrant.objects.count(), 0)
        self.assertEqual(list(Path(self._tmpdir).rglob("*.enc")), [])
