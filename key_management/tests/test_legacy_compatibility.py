"""Tests C12: Backward compatibility with Assignment 1 vault crypto and password change."""

from django.contrib.auth import get_user_model
from django.test import TestCase

from key_management.services import (
    KeyPurpose,
    LockedError,
    UnlockContext,
    UnlockScope,
    WrapPurpose,
    build_share_key_wrap_aad,
    generate_share_key,
    generate_user_keypair,
    unlock_private_key,
    unwrap_for_user,
    wrap_for_user,
)
from vault import service as vault_service
from vault import storage as vault_storage
from vault.tests.support import login, new_client, no_manifest, signup


class LegacyVaultCompatibilityTests(TestCase):
    @no_manifest
    def test_c12_assignment1_vault_and_password_change_preserve_key_management_wraps(self):
        client = new_client()
        old_pw = "InitialVaultPass#2026"
        new_pw = "RotatedVaultPass#2027"
        signup(client, "alice_legacy", old_pw)
        user = get_user_model().objects.get(username="alice_legacy")

        # 1. Create Assignment 1 StoredObject items under old password
        login(client, "alice_legacy", old_pw)
        req = client.get("/").wsgi_request
        muk = vault_service.require_muk(req)

        profile_payload = {
            "full_name": "Alice Legacy",
            "nik": "3174010101010001",
            "mother_maiden_name": "Siti",
            "date_of_birth": "1998-05-05",
            "address": "Jl. Merdeka 1",
            "bank_account": "1234567890",
            "net_worth": "100000000",
        }
        vault_storage.store_profile(user, muk, profile_payload)
        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
        pdf_obj = vault_storage.store_file(user, muk, vault_storage.OFFICE, "slip.pdf", pdf_bytes)

        # 2. Provision Assignment 2/3 RSA keys and wrapped SSK using UnlockContext.from_request
        ssk = generate_share_key()
        wrap_aad = build_share_key_wrap_aad("grant-legacy", user.pk, "owner")
        with UnlockContext.from_request(req) as ctx:
            share_pub = generate_user_keypair(user.pk, KeyPurpose.SHARING, ctx)
            sign_pub = generate_user_keypair(user.pk, KeyPurpose.SIGNING, ctx)
            wrapped_ssk = wrap_for_user(user.pk, WrapPurpose.SHARE_KEY_OWNER, ssk, ctx, wrap_aad)

        # 3. Change password via Assignment 1's vault.service.change_password
        self.assertTrue(vault_service.change_password(user, old_pw, new_pw))

        # Old password can no longer unlock UnlockContext
        with self.assertRaises(LockedError):
            UnlockContext.from_password(user, old_pw)

        # 4. New password unlocks the SAME MUK and opens Assignment 1 + Assignment 2/3 records
        with UnlockContext.from_password(
            user,
            new_pw,
            scopes=[
                UnlockScope.KEY_WRAP,
                UnlockScope.KEY_SHARE_UNWRAP,
                UnlockScope.KEY_SIGN,
            ],
        ) as new_ctx:
            self.assertEqual(
                unwrap_for_user(user.pk, WrapPurpose.SHARE_KEY_OWNER, wrapped_ssk, new_ctx, wrap_aad),
                ssk,
            )
            with unlock_private_key(user.pk, share_pub.key_id, KeyPurpose.SHARING, new_ctx) as sh_handle:
                self.assertEqual(sh_handle.public_fingerprint, share_pub.fingerprint)
            with unlock_private_key(user.pk, sign_pub.key_id, KeyPurpose.SIGNING, new_ctx) as sg_handle:
                self.assertEqual(sg_handle.public_fingerprint, sign_pub.fingerprint)

        # Verify Assignment 1 StoredObject still opens cleanly after password change (fresh user instance)
        fresh_user = get_user_model().objects.get(pk=user.pk)
        new_muk = vault_service.unlock_user(fresh_user, new_pw)
        self.assertIsNotNone(new_muk)
        self.assertEqual(vault_storage.load_profile(fresh_user, new_muk), profile_payload)
        self.assertEqual(vault_storage.load_object(fresh_user, new_muk, pdf_obj.id, "aes").data, pdf_bytes)
