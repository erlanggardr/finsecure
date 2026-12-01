"""Tests C14: Secret hygiene in DB, logs, Django sessions, object reprs, and mock guard."""

import copy
import logging
import pickle
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase, override_settings

from key_management.mocks import InMemoryCryptoService, generate_synthetic_test_certificate
from key_management.services import (
    KeyPurpose,
    UnlockContext,
    UnlockScope,
    WrapPurpose,
    build_share_key_wrap_aad,
    build_shared_document_aad,
    decrypt_aead,
    encrypt_aead,
    generate_share_key,
    generate_user_keypair,
    import_user_keypair,
    make_envelope,
    open_and_rewrap_envelope,
    unlock_private_key,
)
from vault import service as vault_service
from vault.tests.support import login, new_client, no_manifest, signup


class _MemoryLogHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record):
        self.messages.append(self.format(record))


class SecurityAuditTests(TestCase):
    @no_manifest
    def test_c14_no_raw_keys_passphrases_or_plaintext_in_db_logs_sessions_or_repr(self):
        handler = _MemoryLogHandler()
        root_logger = logging.getLogger()
        root_logger.addHandler(handler)
        try:
            client = new_client()
            alice_pw = "AuditAliceSecret!987"
            bob_pw = "AuditBobSecret!654"
            import_pw = "ImportPassphrase#442"
            plaintext = b"%PDF-1.4\nTOP_SECRET_INCOME_PLAIN_TEXT_MARKER\n%%EOF"

            signup(client, "alice_audit", alice_pw)
            alice = get_user_model().objects.get(username="alice_audit")

            client_bob = new_client()
            signup(client_bob, "bob_audit", bob_pw)
            bob = get_user_model().objects.get(username="bob_audit")

            login(client, "alice_audit", alice_pw)
            alice_req = client.get("/").wsgi_request
            alice_muk = vault_service.require_muk(alice_req)

            login(client_bob, "bob_audit", bob_pw)
            bob_req = client_bob.get("/").wsgi_request
            bob_muk = vault_service.require_muk(bob_req)

            ssk = generate_share_key()
            doc_aad = build_shared_document_aad("g-audit", "v-1", "i-1", bob.pk)
            doc_blob = encrypt_aead(ssk, plaintext, doc_aad)

            with UnlockContext.from_request(
                alice_req,
                scopes=[UnlockScope.KEY_MANAGE, UnlockScope.KEY_WRAP, UnlockScope.KEY_SIGN],
            ) as alice_ctx:
                alice_sign_ref = generate_user_keypair(alice.pk, KeyPurpose.SIGNING, alice_ctx)
                with unlock_private_key(alice.pk, alice_sign_ref.key_id, KeyPurpose.SIGNING, alice_ctx) as alice_sign_h:
                    pkcs8_der = alice_sign_h.to_pkcs8_der()
                    priv_repr = repr(alice_sign_h)
                    ctx_repr = repr(alice_ctx)

            with UnlockContext.from_request(bob_req) as bob_ctx:
                bob_share_ref = generate_user_keypair(bob.pk, KeyPurpose.SHARING, bob_ctx)
                exp = datetime.now(timezone.utc) + timedelta(hours=1)
                env = make_envelope(ssk, bob_share_ref, "g-audit", alice.pk, bob.pk, exp)
                with unlock_private_key(bob.pk, bob_share_ref.key_id, KeyPurpose.SHARING, bob_ctx) as bob_priv:
                    bob_der = bob_priv._require_active().private_bytes(
                        serialization.Encoding.DER,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )
                    bob_wrapped_ssk = open_and_rewrap_envelope(
                        env.to_json(),
                        bob_priv,
                        bob_ctx,
                        "g-audit",
                        bob.pk,
                        build_share_key_wrap_aad("g-audit", bob.pk, "recipient"),
                    )

            # Import key with passphrase and verify passphrase never hits DB/logs
            from cryptography.hazmat.primitives.asymmetric import rsa

            imp_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            imp_pem = imp_priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(import_pw.encode("utf-8")),
            )
            with UnlockContext.from_request(alice_req) as alice_ctx2:
                import_user_keypair(alice.pk, KeyPurpose.SHARING, imp_pem, import_pw, alice_ctx2)

            # 1. Inspect raw SQLite rows in key_management_userkeypair
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT key_id, public_key_pem, public_fingerprint, encrypted_private_key, wrap_nonce "
                    "FROM key_management_userkeypair"
                )
                rows = cursor.fetchall()
            self.assertEqual(len(rows), 3)
            raw_db_bytes = b"".join(
                (r[1].encode("utf-8") + r[2].encode("utf-8") + bytes(r[3]) + bytes(r[4])) for r in rows
            )
            for secret_bytes in (
                alice_muk,
                bob_muk,
                ssk,
                pkcs8_der,
                bob_der,
                alice_pw.encode("utf-8"),
                bob_pw.encode("utf-8"),
                import_pw.encode("utf-8"),
                plaintext,
            ):
                self.assertNotIn(secret_bytes, raw_db_bytes)

            # 2. Inspect Django sessions (no raw keys stored in session)
            session_dump = repr(dict(alice_req.session)) + repr(dict(bob_req.session))
            self.assertNotIn(alice_muk.hex(), session_dump)
            self.assertNotIn(bob_muk.hex(), session_dump)
            self.assertNotIn(ssk.hex(), session_dump)

            # 3. Inspect repr() / str() of contexts, handles, blobs, envelopes
            all_reprs = " ".join(
                [
                    ctx_repr,
                    priv_repr,
                    repr(doc_blob),
                    repr(bob_wrapped_ssk),
                    repr(env),
                ]
            )
            for hex_or_text in (
                alice_muk.hex(),
                bob_muk.hex(),
                ssk.hex(),
                pkcs8_der.hex(),
                "TOP_SECRET_INCOME_PLAIN_TEXT_MARKER",
                alice_pw,
                import_pw,
            ):
                self.assertNotIn(hex_or_text, all_reprs)

            # 4. Inspect captured log records
            log_text = "\n".join(handler.messages)
            for sensitive in (
                alice_muk.hex(),
                bob_muk.hex(),
                ssk.hex(),
                alice_pw,
                bob_pw,
                import_pw,
                "TOP_SECRET_INCOME_PLAIN_TEXT_MARKER",
                "BEGIN PRIVATE KEY",
                "BEGIN RSA PRIVATE KEY",
            ):
                self.assertNotIn(sensitive, log_text)
        finally:
            root_logger.removeHandler(handler)

    def test_c14_handles_cannot_be_pickled_or_copied(self):
        muk = generate_share_key()
        with UnlockContext.from_muk(1, muk) as ctx:
            for op in (
                lambda: pickle.dumps(ctx),
                lambda: copy.copy(ctx),
                lambda: copy.deepcopy(ctx),
            ):
                with self.assertRaises(TypeError):
                    op()

        svc = InMemoryCryptoService()
        with svc.make_unlock_context(1, scopes=[UnlockScope.KEY_MANAGE, UnlockScope.KEY_SIGN]) as sctx:
            ref = svc.generate_user_keypair(1, KeyPurpose.SIGNING, sctx)
            ref2 = svc.generate_user_keypair(1, KeyPurpose.SIGNING, sctx, rotate=True)
            retired_ref = svc.get_public_key_by_id(ref.key_id)
            self.assertEqual(retired_ref.status, "RETIRED")
            self.assertIsNotNone(retired_ref.retired_at)
            self.assertEqual(len(svc.list_user_public_keys(1, KeyPurpose.SIGNING)), 2)

            with svc.unlock_private_key(1, ref2.key_id, KeyPurpose.SIGNING, sctx) as handle:
                cert = generate_synthetic_test_certificate(handle)
                self.assertEqual(svc.verify_signing_key_certificate(handle, cert), ref2.fingerprint)
                for op in (
                    lambda: pickle.dumps(handle),
                    lambda: copy.copy(handle),
                    lambda: copy.deepcopy(handle),
                ):
                    with self.assertRaises(TypeError):
                        op()

    @override_settings(DEBUG=False)
    def test_c14_in_memory_mock_refuses_non_test_production_config(self):
        import sys

        orig_argv = list(sys.argv)
        try:
            sys.argv = ["gunicorn", "django_project.wsgi"]
            with self.assertRaises(RuntimeError):
                InMemoryCryptoService()
        finally:
            sys.argv = orig_argv
