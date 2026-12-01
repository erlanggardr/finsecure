"""Tests for authorized reads, IDOR, expiry/revoke, tampering, and audit safety (S8-S11, S17)."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from sharing.crypto import KeyManagementBackend
from sharing.errors import (
    ExpiredError,
    ForbiddenError,
    IntegrityFailedError,
    InvalidInputError,
    NotFoundError,
    RevokedError,
)
from sharing.models import LoanOfficerAssignment, ShareAuditEvent, SharedItem
from sharing.selectors import list_audit_events_for_actor, list_grant_items_for_actor
from sharing.services import (
    decide_share,
    export_envelope,
    get_shared_document,
    import_envelope,
    read_owned_version,
    request_share,
    revoke_share,
)

from .base import SharingTestCase


class SharedDocumentAccessTests(SharingTestCase):
    def _setup_imported_grant(self, version_ids=None):
        vids = version_ids or [self.alice_pdf1_ver.id]
        req = request_share(self.bob, self.alice.pk, vids, self.loan_id, "Access verification")
        grant = decide_share(
            self.alice,
            req.request_id,
            "APPROVE",
            vids,
            self.default_expiry,
            self.alice_ctx,
            now=self.base_now,
        )
        env = export_envelope(self.alice, grant.grant_id, self.alice_ctx, now=self.base_now)
        imported = import_envelope(self.bob, env.to_json(), self.bob_ctx, now=self.base_now)
        return imported

    def test_s8_authorized_officer_reads_exact_bytes(self):
        grant = self._setup_imported_grant([self.alice_pdf1_ver.id, self.alice_img_ver.id])
        pdf_item = next(i for i in grant.items if i.source_version_id == str(self.alice_pdf1_ver.id))
        img_item = next(i for i in grant.items if i.source_version_id == str(self.alice_img_ver.id))

        pdf_doc = get_shared_document(
            self.bob, grant.grant_id, pdf_item.shared_item_id, self.bob_ctx, now=self.base_now
        )
        self.assertEqual(pdf_doc.data, self.pdf1_bytes)
        self.assertEqual(pdf_doc.filename, "payslip.pdf")
        self.assertEqual(pdf_doc.content_type, "application/pdf")

        img_doc = get_shared_document(
            self.bob, grant.grant_id, img_item.shared_item_id, self.bob_ctx, now=self.base_now
        )
        self.assertEqual(img_doc.data, self.img_bytes)
        self.assertEqual(img_doc.content_type, "image/png")

    def test_s9_idor_guessed_item_other_grant_and_owner_vault_denied(self):
        grant1 = self._setup_imported_grant([self.alice_pdf1_ver.id])
        grant2 = self._setup_imported_grant([self.alice_pdf2_ver.id])

        # Guessing shared_item_id from grant2 under grant1 fails with generic NotFoundError.
        with self.assertRaises(NotFoundError):
            get_shared_document(
                self.bob,
                grant1.grant_id,
                grant2.items[0].shared_item_id,
                self.bob_ctx,
                now=self.base_now,
            )

        # Guessing original DocumentVersion ID or random UUID fails with NotFoundError.
        with self.assertRaises(NotFoundError):
            get_shared_document(
                self.bob,
                grant1.grant_id,
                self.alice_pdf2_ver.id,
                self.bob_ctx,
                now=self.base_now,
            )
        with self.assertRaises(NotFoundError):
            get_shared_document(
                self.bob, grant1.grant_id, uuid.uuid4(), self.bob_ctx, now=self.base_now
            )

        # Unrelated officer Carol cannot read Bob's grant.
        with self.assertRaises(NotFoundError):
            get_shared_document(
                self.carol,
                grant1.grant_id,
                grant1.items[0].shared_item_id,
                self.carol_ctx,
                now=self.base_now,
            )

        # Recipient Bob cannot read Alice's owner vault directly using Bob's MUK.
        with self.assertRaises(NotFoundError):
            read_owned_version(self.bob, self.alice_pdf1_ver.id, self.bob_ctx)

    def test_s10_expiry_boundary_revocation_and_officer_reassignment_stop_reads(self):
        grant = self._setup_imported_grant([self.alice_pdf1_ver.id])
        item_id = grant.items[0].shared_item_id

        # 1 second before expiry still succeeds.
        doc = get_shared_document(
            self.bob,
            grant.grant_id,
            item_id,
            self.bob_ctx,
            now=self.default_expiry - timedelta(seconds=1),
        )
        self.assertEqual(doc.data, self.pdf1_bytes)

        # Exact expiry timestamp fails (derived dynamically without background job).
        with self.assertRaises(ExpiredError):
            get_shared_document(
                self.bob, grant.grant_id, item_id, self.bob_ctx, now=self.default_expiry
            )
        self.assertEqual(
            list_grant_items_for_actor(self.bob, grant.grant_id, now=self.default_expiry),
            [],
        )

        # Deactivating officer loan assignment stops reads even while grant is ACTIVE.
        LoanOfficerAssignment.objects.filter(pk=self.assignment.pk).update(is_active=False)
        with self.assertRaises(ForbiddenError):
            get_shared_document(
                self.bob, grant.grant_id, item_id, self.bob_ctx, now=self.base_now
            )
        LoanOfficerAssignment.objects.filter(pk=self.assignment.pk).update(is_active=True)

        # Owner revokes grant -> immediate denial even though Bob imported SSK.
        revoked = revoke_share(self.alice, grant.grant_id, now=self.base_now + timedelta(minutes=1))
        self.assertEqual(revoked.effective_state, "REVOKED")
        # Idempotent second revoke returns safely.
        revoked_again = revoke_share(self.alice, grant.grant_id, now=self.base_now + timedelta(minutes=2))
        self.assertEqual(revoked_again.effective_state, "REVOKED")

        with self.assertRaises(RevokedError):
            get_shared_document(
                self.bob,
                grant.grant_id,
                item_id,
                self.bob_ctx,
                now=self.base_now + timedelta(minutes=3),
            )
        # Original owner vault copy remains intact after revocation.
        owner_doc = read_owned_version(self.alice, self.alice_pdf1_ver.id, self.alice_ctx)
        self.assertEqual(owner_doc.data, self.pdf1_bytes)

    def test_s11_tampered_ciphertext_or_aad_metadata_fails_with_safe_audit(self):
        grant = self._setup_imported_grant([self.alice_pdf1_ver.id])
        item_row = SharedItem.objects.get(pk=grant.items[0].shared_item_id)
        blob_path = Path(self._tmpdir) / item_row.storage_ref
        original_ct = blob_path.read_bytes()

        # Flip one bit in stored ciphertext.
        tampered = bytearray(original_ct)
        tampered[0] ^= 0x01
        blob_path.write_bytes(bytes(tampered))

        with self.assertRaises(IntegrityFailedError):
            get_shared_document(
                self.bob, grant.grant_id, item_row.id, self.bob_ctx, now=self.base_now
            )
        self.assertTrue(
            ShareAuditEvent.objects.filter(
                event_type="SHARED_DOCUMENT_INTEGRITY_FAILED",
                grant_id=grant.grant_id,
                shared_item_id=item_row.id,
            ).exists()
        )

        # Restore ciphertext, then tamper DB AAD-bound source_version_uid.
        blob_path.write_bytes(original_ct)
        SharedItem.objects.filter(pk=item_row.pk).update(source_version_uid=uuid.uuid4())
        with self.assertRaises(IntegrityFailedError):
            get_shared_document(
                self.bob, grant.grant_id, item_row.id, self.bob_ctx, now=self.base_now
            )

    def test_s17_audit_history_is_append_only_scoped_and_contains_no_secrets(self):
        grant = self._setup_imported_grant([self.alice_pdf1_ver.id])
        get_shared_document(
            self.bob, grant.grant_id, grant.items[0].shared_item_id, self.bob_ctx, now=self.base_now
        )

        events = list(ShareAuditEvent.objects.all())
        self.assertGreaterEqual(len(events), 4)

        # Append-only enforcement.
        with self.assertRaises(ValueError):
            events[0].reason_code = "MUTATED"
            events[0].save()
        with self.assertRaises(ValueError):
            events[0].delete()

        # Audit metadata never contains plaintext, MUK, or PEM private key material.
        for ev in events:
            serialized = json.dumps(ev.metadata)
            self.assertNotIn("Alice Payslip", serialized)
            self.assertNotIn("BEGIN PRIVATE KEY", serialized)
            self.assertNotIn(self.alice_muk.hex(), serialized)
            self.assertNotIn(self.bob_muk.hex(), serialized)

        # Scoped audit selector blocks unrelated users and rejects malformed limits.
        self.assertTrue(len(list_audit_events_for_actor(self.alice, grant_id=grant.grant_id)) >= 1)
        self.assertTrue(len(list_audit_events_for_actor(self.bob, grant_id=grant.grant_id)) >= 1)
        with self.assertRaises(NotFoundError):
            list_audit_events_for_actor(self.carol, grant_id=grant.grant_id)
        with self.assertRaises(InvalidInputError):
            list_audit_events_for_actor(self.alice, limit="invalid")
        with self.assertRaises(InvalidInputError):
            list_audit_events_for_actor(self.alice, limit=True)

    def test_no_production_stub_fallback_when_key_management_absent(self):
        # Production KeyManagementBackend must fail loudly rather than falling back to a stub.
        import importlib.util

        if importlib.util.find_spec("key_management") is None:
            with self.assertRaises(ImproperlyConfigured):
                KeyManagementBackend().generate_share_key()
