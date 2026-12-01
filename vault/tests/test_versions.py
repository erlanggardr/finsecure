"""Tests for immutable document versions, signed PDF persistence, and A1 compatibility (S13-S16, S18)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from sharing.errors import (
    ConflictError,
    InvalidInputError,
    LockedError,
    NotFoundError,
    SignatureInvalidError,
    UnsupportedPdfError,
)
from sharing.services import (
    decide_share,
    export_envelope,
    get_shared_document,
    import_envelope,
    request_share,
)
from sharing.tests.base import SharingTestCase
from sharing.tests.crypto_fixtures import (
    TestUnlockContext,
    make_synthetic_signed_pdf,
    verify_synthetic_signed_pdf,
)
from vault import storage as vault_storage
from vault.models import DocumentVersion, SignedVersionMetadata, StoredObject
from vault.versions import (
    list_owned_versions,
    read_owned_version,
    save_signed_version,
    sync_owner_versions,
)


class DocumentVersionAndSigningTests(SharingTestCase):
    def _sample_summary(self, field_name="Sig_Alice_1"):
        return {
            "certificate_fingerprint": hashlib.sha256(b"alice-signing-cert").hexdigest(),
            "field_name": field_name,
            "signed_at_claimed": datetime(2026, 12, 1, 12, 30, 0, tzinfo=timezone.utc),
            "metadata": {"reason": "Borrower loan agreement"},
        }

    def test_s13_save_signed_version_preserves_exact_bytes_and_original(self):
        orig_doc = read_owned_version(self.alice, self.alice_pdf1_ver.id, self.alice_ctx)
        self.assertEqual(orig_doc.data, self.pdf1_bytes)

        signed_bytes, _ = make_synthetic_signed_pdf(orig_doc.data, field_name="Sig_Alice_1")
        v2 = save_signed_version(
            self.alice,
            self.alice_pdf1_ver.id,
            signed_bytes,
            self._sample_summary("Sig_Alice_1"),
            self.alice_ctx,
            verify_callback=verify_synthetic_signed_pdf,
            idempotency_key="sign-req-001",
        )

        self.assertEqual(v2.ordinal, 2)
        self.assertTrue(v2.is_signed)
        self.assertEqual(v2.parent_version_id, str(self.alice_pdf1_ver.id))
        self.assertEqual(v2.logical_document_id, str(self.alice_pdf1_ver.logical_document_id))
        self.assertEqual(v2.byte_length, len(signed_bytes))
        self.assertIsNotNone(v2.signature_summary)
        self.assertEqual(v2.signature_summary.field_name, "Sig_Alice_1")

        # Reading back returns byte-for-byte identical signed PDF.
        read_v2 = read_owned_version(self.alice, v2.version_id, self.alice_ctx)
        self.assertEqual(read_v2.data, signed_bytes)
        self.assertEqual(hashlib.sha256(read_v2.data).hexdigest(), hashlib.sha256(signed_bytes).hexdigest())
        self.assertTrue(verify_synthetic_signed_pdf(read_v2.data)["bottom_line"])

        # Original v1 remains byte-for-byte unchanged and uses a distinct DEK.
        read_v1 = read_owned_version(self.alice, self.alice_pdf1_ver.id, self.alice_ctx)
        self.assertEqual(read_v1.data, self.pdf1_bytes)
        v2_row = DocumentVersion.objects.select_related("stored_object").get(pk=v2.version_id)
        self.assertNotEqual(v2_row.stored_object_id, self.alice_pdf1_obj.id)
        self.assertNotEqual(bytes(v2_row.stored_object.wrapped_dek), bytes(self.alice_pdf1_obj.wrapped_dek))

        # Duplicate browser submission with same idempotency key raises ConflictError.
        with self.assertRaises(ConflictError):
            save_signed_version(
                self.alice,
                self.alice_pdf1_ver.id,
                signed_bytes,
                self._sample_summary("Sig_Alice_1"),
                self.alice_ctx,
                verify_callback=verify_synthetic_signed_pdf,
                idempotency_key="sign-req-001",
            )

        # DocumentVersion and SignedVersionMetadata are immutable once persisted.
        with self.assertRaises(ValueError):
            v2_row.ordinal = 99
            v2_row.save()
        meta_row = SignedVersionMetadata.objects.get(version=v2_row)
        with self.assertRaises(ValueError):
            meta_row.signature_field_name = "Tampered"
            meta_row.save()

    def test_s14_and_s15_old_grant_excludes_signed_version_until_fresh_consent_and_verifies(self):
        # Grant 1 approves unsigned v1.
        req1 = request_share(self.bob, self.alice.pk, [self.alice_pdf1_ver.id], self.loan_id, "Unsigned")
        grant1 = decide_share(
            self.alice,
            req1.request_id,
            "APPROVE",
            [self.alice_pdf1_ver.id],
            self.default_expiry,
            self.alice_ctx,
            now=self.base_now,
        )
        env1 = export_envelope(self.alice, grant1.grant_id, self.alice_ctx, now=self.base_now)
        import_envelope(self.bob, env1.to_json(), self.bob_ctx, now=self.base_now)

        # Alice creates signed v2.
        signed_bytes, _ = make_synthetic_signed_pdf(self.pdf1_bytes, field_name="Sig_Loan_2")
        v2 = save_signed_version(
            self.alice,
            self.alice_pdf1_ver.id,
            signed_bytes,
            self._sample_summary("Sig_Loan_2"),
            self.alice_ctx,
            verify_callback=verify_synthetic_signed_pdf,
        )

        # S14: Old grant1 still only contains v1 and returns unsigned v1 bytes.
        self.assertEqual(len(grant1.items), 1)
        old_doc = get_shared_document(
            self.bob, grant1.grant_id, grant1.items[0].shared_item_id, self.bob_ctx, now=self.base_now
        )
        self.assertEqual(old_doc.data, self.pdf1_bytes)
        with self.assertRaises(NotFoundError):
            get_shared_document(self.bob, grant1.grant_id, v2.version_id, self.bob_ctx, now=self.base_now)

        # S15: Fresh request + explicit consent for signed v2 returns exact signed bytes that verify.
        req2 = request_share(self.bob, self.alice.pk, [v2.version_id], self.loan_id, "Signed PDF")
        grant2 = decide_share(
            self.alice,
            req2.request_id,
            "APPROVE",
            [v2.version_id],
            self.default_expiry,
            self.alice_ctx,
            now=self.base_now,
        )
        env2 = export_envelope(self.alice, grant2.grant_id, self.alice_ctx, now=self.base_now)
        import_envelope(self.bob, env2.to_json(), self.bob_ctx, now=self.base_now)

        shared_signed = get_shared_document(
            self.bob, grant2.grant_id, grant2.items[0].shared_item_id, self.bob_ctx, now=self.base_now
        )
        self.assertEqual(shared_signed.data, signed_bytes)
        report = verify_synthetic_signed_pdf(shared_signed.data)
        self.assertTrue(report["integrity_ok"])
        self.assertTrue(report["cryptographic_validity"])
        self.assertTrue(report["bottom_line"])

    def test_s16_invalid_pdf_unsigned_pdf_tampered_sig_and_unauthorized_save_rejected(self):
        before_count = DocumentVersion.objects.count()
        signed_bytes, _ = make_synthetic_signed_pdf(self.pdf1_bytes)

        # Non-PDF original (PNG ID card) cannot be signed.
        with self.assertRaises(UnsupportedPdfError):
            save_signed_version(
                self.alice,
                self.alice_img_ver.id,
                signed_bytes,
                self._sample_summary(),
                self.alice_ctx,
            )

        # Non-PDF bytes rejected.
        with self.assertRaises(UnsupportedPdfError):
            save_signed_version(
                self.alice,
                self.alice_pdf1_ver.id,
                b"not a pdf at all",
                self._sample_summary(),
                self.alice_ctx,
            )

        # Unsigned PDF without /ByteRange and /Contents rejected.
        with self.assertRaises(SignatureInvalidError):
            save_signed_version(
                self.alice,
                self.alice_pdf1_ver.id,
                self.pdf1_bytes,
                self._sample_summary(),
                self.alice_ctx,
            )

        # Tampered signed PDF fails verify_callback and creates no new version.
        tampered = signed_bytes.replace(b"Alice Payslip", b"Alice Tamperd")
        with self.assertRaises(SignatureInvalidError):
            save_signed_version(
                self.alice,
                self.alice_pdf1_ver.id,
                tampered,
                self._sample_summary(),
                self.alice_ctx,
                verify_callback=verify_synthetic_signed_pdf,
            )

        # Unauthorized actor (Bob or Dave) cannot save signed version of Alice's PDF.
        with self.assertRaises(NotFoundError):
            save_signed_version(
                self.bob,
                self.alice_pdf1_ver.id,
                signed_bytes,
                self._sample_summary(),
                self.bob_ctx,
            )

        # Locked context rejected.
        closed = TestUnlockContext(self.alice.pk, self.alice_muk)
        closed.close()
        with self.assertRaises(LockedError):
            save_signed_version(
                self.alice,
                self.alice_pdf1_ver.id,
                signed_bytes,
                self._sample_summary(),
                closed,
            )

        # Secret metadata rejected.
        bad_summary = self._sample_summary()
        bad_summary["metadata"] = {"private_key": "-----BEGIN PRIVATE KEY-----"}
        with self.assertRaises(InvalidInputError):
            save_signed_version(
                self.alice,
                self.alice_pdf1_ver.id,
                signed_bytes,
                bad_summary,
                self.alice_ctx,
            )

        self.assertEqual(DocumentVersion.objects.count(), before_count)

    def test_s18_legacy_stored_object_adaptation_and_a1_upload_read_paths(self):
        # Simulate a pre-migration StoredObject that lacked a DocumentVersion row.
        DocumentVersion.objects.filter(stored_object=self.alice_pdf2_obj).delete()
        self.assertFalse(DocumentVersion.objects.filter(stored_object=self.alice_pdf2_obj).exists())

        adapted = sync_owner_versions(self.alice)
        self.assertEqual(adapted, 1)
        v1 = DocumentVersion.objects.get(stored_object=self.alice_pdf2_obj)
        self.assertEqual(v1.ordinal, 1)
        self.assertEqual(v1.logical_document_id, self.alice_pdf2_obj.id)

        # Original Assignment 1 load_object path still works identically.
        loaded = vault_storage.load_object(self.alice, self.alice_muk, self.alice_pdf2_obj.id, cipher="aes")
        self.assertEqual(loaded.data, self.pdf2_bytes)
        self.assertEqual(loaded.filename, "tax_return.pdf")

        # list_owned_versions returns clean metadata without secrets and supports pdf_only filter.
        versions = list_owned_versions(self.alice)
        self.assertEqual(len(versions), StoredObject.objects.filter(owner=self.alice).count())

        # pdf_only returns PDF uploads from Assignment 1 store_file and excludes PNG images.
        pdf_versions = list_owned_versions(self.alice, pdf_only=True)
        pdf_ids = {v.version_id for v in pdf_versions}
        self.assertIn(str(self.alice_pdf1_ver.id), pdf_ids)
        self.assertNotIn(str(self.alice_img_ver.id), pdf_ids)
        self.assertEqual(
            next(v for v in pdf_versions if v.version_id == str(self.alice_pdf1_ver.id)).filename,
            "payslip.pdf",
        )

    def test_backfill_migration_function_preserves_ciphertext_and_digest(self):
        from importlib import import_module

        from django.apps import apps

        backfill_mod = import_module("vault.migrations.0005_backfill_document_versions")
        before_digest = bytes(self.alice_pdf1_obj.digest)
        before_wrapped_dek = bytes(self.alice_pdf1_obj.wrapped_dek)
        before_blob = bytes(self.alice_pdf1_obj.aes_inline)

        DocumentVersion.objects.filter(stored_object=self.alice_pdf1_obj).delete()
        backfill_mod.backfill_document_versions(apps, None)

        self.alice_pdf1_obj.refresh_from_db()
        self.assertEqual(bytes(self.alice_pdf1_obj.digest), before_digest)
        self.assertEqual(bytes(self.alice_pdf1_obj.wrapped_dek), before_wrapped_dek)
        self.assertEqual(bytes(self.alice_pdf1_obj.aes_inline), before_blob)
        v1 = DocumentVersion.objects.get(stored_object=self.alice_pdf1_obj)
        self.assertEqual(v1.ordinal, 1)
        self.assertFalse(v1.is_signed)
