"""Tests for RSA-OAEP key envelope export, validation, replay protection, and import (S2, S7, S8, S10)."""

from __future__ import annotations

import json
import secrets
from datetime import timedelta

from sharing.errors import (
    ConflictError,
    ExpiredError,
    ForbiddenError,
    IntegrityFailedError,
    InvalidInputError,
    KeyMismatchError,
    LockedError,
    NotFoundError,
    RevokedError,
)
from sharing.models import RecipientKeyImport, ShareGrant
from sharing.services import (
    decide_share,
    export_envelope,
    import_envelope,
    request_share,
    revoke_share,
)

from .base import SharingTestCase
from .crypto_fixtures import TestUnlockContext


class EnvelopeImportExportTests(SharingTestCase):
    def _create_approved_grant(self, version_ids=None):
        vids = version_ids or [self.alice_pdf1_ver.id]
        req = request_share(self.bob, self.alice.pk, vids, self.loan_id, "Envelope test")
        return decide_share(
            self.alice,
            req.request_id,
            "APPROVE",
            vids,
            self.default_expiry,
            self.alice_ctx,
            now=self.base_now,
        )

    def test_s8_owner_export_is_stable_and_recipient_import_succeeds(self):
        grant = self._create_approved_grant()

        env1 = export_envelope(self.alice, grant.grant_id, self.alice_ctx, now=self.base_now)
        env2 = export_envelope(self.alice, grant.grant_id, self.alice_ctx, now=self.base_now)
        self.assertEqual(env1.to_json(), env2.to_json())

        # Recipient imports JSON string envelope.
        imported = import_envelope(self.bob, env1.to_json(), self.bob_ctx, now=self.base_now)
        self.assertTrue(imported.has_key_import)

        # Stored RecipientKeyImport holds wrapped SSK only, never raw SSK.
        rec_import = RecipientKeyImport.objects.get(grant_id=grant.grant_id, recipient=self.bob)
        self.assertIn("AES-256-GCM", rec_import.recipient_wrapped_ssk)
        self.assertIn("share-key-recipient", rec_import.recipient_wrapped_ssk)

        # Re-importing the exact same envelope is idempotent.
        imported_again = import_envelope(self.bob, env1.to_json(), self.bob_ctx, now=self.base_now)
        self.assertTrue(imported_again.has_key_import)
        self.assertEqual(RecipientKeyImport.objects.filter(grant_id=grant.grant_id).count(), 1)

    def test_export_restricted_to_active_unexpired_owner(self):
        grant = self._create_approved_grant()

        # Recipient and third party cannot export envelope.
        with self.assertRaises(ForbiddenError):
            export_envelope(self.bob, grant.grant_id, self.bob_ctx, now=self.base_now)
        with self.assertRaises(ForbiddenError):
            export_envelope(self.dave, grant.grant_id, self.dave_ctx, now=self.base_now)

        # Expired grant export denied.
        with self.assertRaises(ExpiredError):
            export_envelope(self.alice, grant.grant_id, self.alice_ctx, now=self.default_expiry)

        # Revoked grant export denied.
        revoke_share(self.alice, grant.grant_id, now=self.base_now)
        with self.assertRaises(RevokedError):
            export_envelope(self.alice, grant.grant_id, self.alice_ctx, now=self.base_now)

    def test_s7_wrong_recipient_wrong_header_forged_ssk_and_replay_denied(self):
        grant1 = self._create_approved_grant([self.alice_pdf1_ver.id])
        grant2 = self._create_approved_grant([self.alice_pdf2_ver.id])
        env1 = export_envelope(self.alice, grant1.grant_id, self.alice_ctx, now=self.base_now)

        # Wrong recipient (Carol) cannot import Bob's envelope.
        with self.assertRaises(ForbiddenError):
            import_envelope(self.carol, env1.to_json(), self.carol_ctx, now=self.base_now)

        # Tampered header: swap grant_id to replay env1 against grant2.
        tampered = json.loads(env1.to_json())
        tampered["grant_id"] = grant2.grant_id
        with self.assertRaises((IntegrityFailedError, KeyMismatchError)):
            import_envelope(self.bob, json.dumps(tampered), self.bob_ctx, now=self.base_now)

        # Tampered header: extend expires_at.
        tampered_exp = json.loads(env1.to_json())
        tampered_exp["expires_at"] = "2099-01-01T00:00:00Z"
        with self.assertRaises(KeyMismatchError):
            import_envelope(self.bob, json.dumps(tampered_exp), self.bob_ctx, now=self.base_now)

        # Tampered header: wrong owner_id.
        tampered_owner = json.loads(env1.to_json())
        tampered_owner["owner_id"] = str(self.dave.pk)
        with self.assertRaises(KeyMismatchError):
            import_envelope(self.bob, json.dumps(tampered_owner), self.bob_ctx, now=self.base_now)

        # Forged envelope encrypted to Bob's public key with a random fake SSK for grant2
        # (even before owner has exported grant2's real envelope!) must fail SSK verification.
        forged_env = self.crypto.make_envelope(
            secrets.token_bytes(32),
            self.bob_key,
            grant2.grant_id,
            self.alice.pk,
            self.bob.pk,
            self.default_expiry,
            now=self.base_now,
        )
        with self.assertRaises(IntegrityFailedError):
            import_envelope(self.bob, forged_env.to_json(), self.bob_ctx, now=self.base_now)

        # Oversized or malformed envelope rejected.
        with self.assertRaises(InvalidInputError):
            import_envelope(self.bob, "{" + " " * 9000 + "}", self.bob_ctx, now=self.base_now)

        # Nonexistent grant ID in envelope cannot create a grant.
        ghost_env = self.crypto.make_envelope(
            secrets.token_bytes(32),
            self.bob_key,
            "00000000-0000-0000-0000-000000000001",
            self.alice.pk,
            self.bob.pk,
            self.default_expiry,
            now=self.base_now,
        )
        with self.assertRaises(NotFoundError):
            import_envelope(self.bob, ghost_env.to_json(), self.bob_ctx, now=self.base_now)

        self.assertEqual(RecipientKeyImport.objects.count(), 0)

    def test_s7_different_envelope_for_already_imported_grant_conflicts(self):
        grant = self._create_approved_grant()
        env1 = export_envelope(self.alice, grant.grant_id, self.alice_ctx, now=self.base_now)
        import_envelope(self.bob, env1.to_json(), self.bob_ctx, now=self.base_now)

        # Clear issued_envelope_sha256 to simulate a freshly re-encrypted envelope with same SSK
        # (different OAEP randomness -> different sha256) and ensure conflict is still enforced.
        grant_row = ShareGrant.objects.get(pk=grant.grant_id)
        owner_aad = self.crypto.build_share_key_wrap_aad(grant_row.id, self.alice.pk, "owner")
        ssk = self.crypto.unwrap_for_user(
            self.alice.pk,
            "share-key-owner",
            self.crypto.parse_wrapped_blob(grant_row.owner_wrapped_ssk),
            self.alice_ctx,
            owner_aad,
        )
        env2 = self.crypto.make_envelope(
            ssk,
            self.bob_key,
            grant.grant_id,
            self.alice.pk,
            self.bob.pk,
            self.default_expiry,
            now=self.base_now,
        )
        ShareGrant.objects.filter(pk=grant.grant_id).update(issued_envelope_sha256="")

        with self.assertRaises(ConflictError):
            import_envelope(self.bob, env2.to_json(), self.bob_ctx, now=self.base_now)

    def test_s10_import_denied_when_revoked_expired_or_locked(self):
        grant = self._create_approved_grant()
        env = export_envelope(self.alice, grant.grant_id, self.alice_ctx, now=self.base_now)

        # Locked recipient context fails.
        locked = TestUnlockContext(self.bob.pk, self.bob_muk)
        locked.close()
        with self.assertRaises(LockedError):
            import_envelope(self.bob, env.to_json(), locked, now=self.base_now)

        # Exact expiry timestamp fails.
        with self.assertRaises(ExpiredError):
            import_envelope(self.bob, env.to_json(), self.bob_ctx, now=self.default_expiry)

        # Revoked grant fails.
        revoke_share(self.alice, grant.grant_id, now=self.base_now)
        with self.assertRaises(RevokedError):
            import_envelope(self.bob, env.to_json(), self.bob_ctx, now=self.base_now + timedelta(seconds=5))
