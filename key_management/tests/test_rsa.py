"""Tests C6, C7, C11, C13: RSA-3072 key lifecycle, import validation, rotation, and signing isolation."""

import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from django.contrib.auth import get_user_model
from django.db import IntegrityError as DbIntegrityError
from django.test import TestCase

from key_management.mocks import generate_synthetic_test_certificate
from key_management.models import UserKeyPair
from key_management.services import (
    ConflictError,
    ForbiddenError,
    InvalidInputError,
    KeyMismatchError,
    KeyNotFoundError,
    KeyPurpose,
    KeyStatus,
    LockedError,
    RevokedError,
    UnlockContext,
    UnlockScope,
    generate_share_key,
    generate_user_keypair,
    get_active_public_key,
    get_public_key_by_id,
    import_user_keypair,
    list_user_public_keys,
    make_envelope,
    open_envelope,
    unlock_private_key,
    verify_signing_key_certificate,
)


class RsaKeyLifecycleTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.alice = User.objects.create_user(username="alice_rsa", password="pw1")
        cls.bob = User.objects.create_user(username="bob_rsa", password="pw2")
        cls.alice_muk = generate_share_key()
        cls.bob_muk = generate_share_key()

        # Pre-generate reusable RSA-3072 key material for fast import tests
        cls.external_rsa_3072 = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.external_rsa_pem = cls.external_rsa_3072.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cls.external_rsa_enc_pem = cls.external_rsa_3072.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"import-secret-99"),
        )
        cls.external_pub_pem = cls.external_rsa_3072.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def _ctx(self, user, muk, *, scopes=None):
        return UnlockContext.from_muk(user.pk, muk, scopes=scopes)

    def test_c6_generate_user_keys_with_purposes_and_encrypted_storage(self):
        with self._ctx(self.alice, self.alice_muk) as ctx:
            sharing_ref = generate_user_keypair(self.alice.pk, KeyPurpose.SHARING, ctx)
            signing_ref = generate_user_keypair(self.alice.pk, KeyPurpose.SIGNING, ctx)

            self.assertNotEqual(sharing_ref.key_id, signing_ref.key_id)
            self.assertNotEqual(sharing_ref.fingerprint, signing_ref.fingerprint)
            self.assertEqual(sharing_ref.purpose, KeyPurpose.SHARING.value)
            self.assertEqual(signing_ref.purpose, KeyPurpose.SIGNING.value)
            self.assertEqual(sharing_ref.status, KeyStatus.ACTIVE.value)

            pub_obj = serialization.load_pem_public_key(sharing_ref.public_pem.encode("ascii"))
            self.assertIsInstance(pub_obj, rsa.RSAPublicKey)
            self.assertEqual(pub_obj.key_size, 3072)
            expected_fp = hashlib.sha256(
                pub_obj.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            ).hexdigest()
            self.assertEqual(sharing_ref.fingerprint, expected_fp)

            # Check DB stores only encrypted private key bytes
            row = UserKeyPair.objects.get(pk=sharing_ref.key_id)
            self.assertEqual(len(bytes(row.wrap_nonce)), 12)
            self.assertNotIn(b"PRIVATE KEY", bytes(row.encrypted_private_key))

            # rotate=False prevents overwriting active key
            with self.assertRaises(ConflictError):
                generate_user_keypair(self.alice.pk, KeyPurpose.SHARING, ctx, rotate=False)

            # Partial unique constraint enforces one active key per user/purpose at DB level
            with self.assertRaises(DbIntegrityError):
                UserKeyPair.objects.create(
                    user=self.alice,
                    purpose=UserKeyPair.SHARING,
                    public_key_pem=sharing_ref.public_pem,
                    public_fingerprint="0" * 64,
                    encrypted_private_key=b"x" * 64,
                    wrap_nonce=b"n" * 12,
                    status=UserKeyPair.ACTIVE,
                )

    def test_c7_import_valid_and_reject_invalid_keys_without_db_mutation(self):
        # Invalid imports rejected cleanly with zero DB rows created
        rsa_2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        ec_key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        ed_key = ed25519.Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        other_pub_pem = rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

        with self._ctx(self.bob, self.bob_muk) as ctx:
            before_count = UserKeyPair.objects.filter(user=self.bob).count()

            invalid_cases = [
                (b"not a pem", None, InvalidInputError),
                (self.external_rsa_pem[:100], None, InvalidInputError),
                (self.external_rsa_enc_pem, "wrong-passphrase", InvalidInputError),
                (self.external_rsa_enc_pem, None, InvalidInputError),
                (self.external_rsa_pem, "", InvalidInputError),
                (rsa_2048, None, InvalidInputError),
                (ec_key, None, InvalidInputError),
                (ed_key, None, InvalidInputError),
            ]
            for pem, pw, exc_cls in invalid_cases:
                with self.assertRaises(exc_cls):
                    import_user_keypair(self.bob.pk, KeyPurpose.SHARING, pem, pw, ctx)

            with self.assertRaises(KeyMismatchError):
                import_user_keypair(
                    self.bob.pk,
                    KeyPurpose.SHARING,
                    self.external_rsa_pem,
                    None,
                    ctx,
                    expected_public_pem=other_pub_pem,
                )

            self.assertEqual(UserKeyPair.objects.filter(user=self.bob).count(), before_count)

            # Valid encrypted PKCS#8 import with matching expected_public_pem
            imported_ref = import_user_keypair(
                self.bob.pk,
                KeyPurpose.SHARING,
                self.external_rsa_enc_pem,
                "import-secret-99",
                ctx,
                expected_public_pem=self.external_pub_pem,
            )
            self.assertEqual(get_active_public_key(self.bob.pk, KeyPurpose.SHARING).key_id, imported_ref.key_id)

            # Duplicate fingerprint rejected even for another user/purpose
            with self._ctx(self.alice, self.alice_muk) as alice_ctx:
                with self.assertRaises(ConflictError):
                    import_user_keypair(self.alice.pk, KeyPurpose.SIGNING, self.external_rsa_pem, None, alice_ctx)

    def test_c11_key_rotation_retains_old_keys_for_historical_envelopes_and_verification(self):
        with self._ctx(self.bob, self.bob_muk) as bob_ctx:
            k1 = generate_user_keypair(self.bob.pk, KeyPurpose.SHARING, bob_ctx)
            ssk = generate_share_key()
            from datetime import datetime, timedelta, timezone

            exp = datetime.now(timezone.utc) + timedelta(hours=2)
            env_for_k1 = make_envelope(ssk, k1, "grant-rot", self.alice.pk, self.bob.pk, exp)

            # Rotate Bob's SHARING key
            k2 = generate_user_keypair(self.bob.pk, KeyPurpose.SHARING, bob_ctx, rotate=True)
            self.assertNotEqual(k1.key_id, k2.key_id)

            # k1 is RETIRED, k2 is ACTIVE
            k1_reloaded = get_public_key_by_id(k1.key_id)
            self.assertEqual(k1_reloaded.status, KeyStatus.RETIRED.value)
            self.assertIsNotNone(k1_reloaded.retired_at)
            self.assertEqual(get_active_public_key(self.bob.pk, KeyPurpose.SHARING).key_id, k2.key_id)
            self.assertEqual(len(list_user_public_keys(self.bob.pk, KeyPurpose.SHARING)), 2)

            # Historical envelope still opens using retired k1
            with unlock_private_key(self.bob.pk, k1.key_id, KeyPurpose.SHARING, bob_ctx) as k1_handle:
                self.assertEqual(open_envelope(env_for_k1, k1_handle, "grant-rot", self.bob.pk), ssk)

            # Cannot open k1's envelope with k2
            with unlock_private_key(self.bob.pk, k2.key_id, KeyPurpose.SHARING, bob_ctx) as k2_handle:
                with self.assertRaises(KeyMismatchError):
                    open_envelope(env_for_k1, k2_handle, "grant-rot", self.bob.pk)

        # SIGNING key rotation: historical public key retrievable, but retired private key cannot be unlocked
        with self._ctx(
            self.alice, self.alice_muk, scopes=[UnlockScope.KEY_MANAGE, UnlockScope.KEY_SIGN]
        ) as alice_ctx:
            s1 = generate_user_keypair(self.alice.pk, KeyPurpose.SIGNING, alice_ctx)
            s2 = generate_user_keypair(self.alice.pk, KeyPurpose.SIGNING, alice_ctx, rotate=True)
            self.assertEqual(get_public_key_by_id(s1.key_id).status, KeyStatus.RETIRED.value)
            self.assertEqual(get_active_public_key(self.alice.pk, KeyPurpose.SIGNING).key_id, s2.key_id)
            with self.assertRaises(RevokedError):
                unlock_private_key(self.alice.pk, s1.key_id, KeyPurpose.SIGNING, alice_ctx)

    def test_c13_signing_key_scope_certificate_binding_and_purpose_isolation(self):
        with self._ctx(self.alice, self.alice_muk) as default_ctx:
            share_ref = generate_user_keypair(self.alice.pk, KeyPurpose.SHARING, default_ctx)
            sign_ref = generate_user_keypair(self.alice.pk, KeyPurpose.SIGNING, default_ctx)

            # Default scopes do NOT include KEY_SIGN
            with self.assertRaises(ForbiddenError):
                unlock_private_key(self.alice.pk, sign_ref.key_id, KeyPurpose.SIGNING, default_ctx)

            # Sharing handle cannot sign or export PKCS#8 DER
            with unlock_private_key(self.alice.pk, share_ref.key_id, KeyPurpose.SHARING, default_ctx) as share_h:
                with self.assertRaises(KeyMismatchError):
                    share_h.sign_pkcs1v15_sha256(b"pdf-bytes")
                with self.assertRaises(KeyMismatchError):
                    share_h.sign_pss_sha256(b"pdf-bytes")
                with self.assertRaises(KeyMismatchError):
                    share_h.to_pkcs8_der()
                with self.assertRaises(KeyMismatchError):
                    share_h.private_bytes(
                        serialization.Encoding.DER,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )

        # Unlocking SIGNING key requires explicit KEY_SIGN scope
        with self._ctx(self.alice, self.alice_muk, scopes=[UnlockScope.KEY_SIGN]) as sign_ctx:
            # Cross-user unlock rejected
            with self.assertRaises(ForbiddenError):
                unlock_private_key(self.bob.pk, sign_ref.key_id, KeyPurpose.SIGNING, sign_ctx)
            # Wrong scope for SHARING rejected
            with self.assertRaises(ForbiddenError):
                unlock_private_key(self.alice.pk, sign_ref.key_id, KeyPurpose.SHARING, sign_ctx)
            # Missing key rejected
            with self.assertRaises(KeyNotFoundError):
                unlock_private_key(self.alice.pk, "00000000-0000-0000-0000-000000000000", KeyPurpose.SIGNING, sign_ctx)

        with self._ctx(
            self.alice,
            self.alice_muk,
            scopes=[UnlockScope.KEY_SHARE_UNWRAP, UnlockScope.KEY_SIGN],
        ) as dual_ctx:
            # Wrong purpose on existing key rejected with KeyMismatchError
            with self.assertRaises(KeyMismatchError):
                unlock_private_key(self.alice.pk, sign_ref.key_id, KeyPurpose.SHARING, dual_ctx)
            with self.assertRaises(KeyMismatchError):
                unlock_private_key(self.alice.pk, share_ref.key_id, KeyPurpose.SIGNING, dual_ctx)

        with self._ctx(self.alice, self.alice_muk, scopes=[UnlockScope.KEY_SIGN]) as sign_ctx:

            with unlock_private_key(self.alice.pk, sign_ref.key_id, KeyPurpose.SIGNING, sign_ctx) as sign_h:
                # SIGNING handle cannot decrypt OAEP
                with self.assertRaises(KeyMismatchError):
                    sign_h.decrypt_oaep_sha256(b"x" * 384, b"label")

                # Certificate binding check passes with matching cert, fails with other cert
                matching_cert = generate_synthetic_test_certificate(sign_h, common_name="Alice Borrower")
                self.assertEqual(verify_signing_key_certificate(sign_h, matching_cert), sign_ref.fingerprint)
                self.assertEqual(
                    verify_signing_key_certificate(sign_h, matching_cert.public_bytes(serialization.Encoding.PEM)),
                    sign_ref.fingerprint,
                )
                self.assertEqual(
                    verify_signing_key_certificate(sign_h, matching_cert.public_bytes(serialization.Encoding.DER)),
                    sign_ref.fingerprint,
                )

                other_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
                from datetime import datetime, timedelta, timezone

                now = datetime.now(timezone.utc)
                mismatched_cert = (
                    x509.CertificateBuilder()
                    .subject_name(matching_cert.subject)
                    .issuer_name(matching_cert.issuer)
                    .public_key(other_priv.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1))
                    .not_valid_after(now + timedelta(days=1))
                    .sign(other_priv, hashes.SHA256())
                )
                with self.assertRaises(KeyMismatchError):
                    verify_signing_key_certificate(sign_h, mismatched_cert)

                # Signature verification with public key
                payload = b"%PDF-1.4\n...byte-range-digest..."
                sig_pkcs1 = sign_h.sign_pkcs1v15_sha256(payload)
                sign_h.public_key().verify(sig_pkcs1, payload, padding.PKCS1v15(), hashes.SHA256())

                sig_pss = sign_h.sign_pss_sha256(payload)
                sign_h.public_key().verify(
                    sig_pss,
                    payload,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256(),
                )

                # In-memory P4 adapter check: DER/PKCS8/NoEncryption allowed, PEM/encrypted rejected
                der = sign_h.private_bytes(
                    serialization.Encoding.DER,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
                self.assertGreater(len(der), 1000)
                with self.assertRaises(InvalidInputError):
                    sign_h.private_bytes(
                        serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )

            # Closed handle raises LockedError
            with self.assertRaises(LockedError):
                sign_h.sign_pkcs1v15_sha256(b"after-close")

            # Non-finite / out-of-bounds TTL rejected on unlock_private_key and PrivateKeyHandle
            for bad_ttl in (float("nan"), float("inf"), -5.0, 901.0):
                with self.subTest(bad_ttl=bad_ttl):
                    with self.assertRaises(InvalidInputError):
                        unlock_private_key(
                            self.alice.pk,
                            sign_ref.key_id,
                            KeyPurpose.SIGNING,
                            sign_ctx,
                            handle_ttl_seconds=bad_ttl,
                        )
                    with self.assertRaises(InvalidInputError):
                        from key_management.types import PrivateKeyHandle

                        PrivateKeyHandle(
                            key_id=sign_ref.key_id,
                            user_id=str(self.alice.pk),
                            purpose=KeyPurpose.SIGNING,
                            public_fingerprint=sign_ref.fingerprint,
                            public_pem=sign_ref.public_pem,
                            private_key=other_priv,
                            ttl_seconds=bad_ttl,
                        )

            # Retired SIGNING key cannot be unlocked even with explicit allow_retired=True
            with self._ctx(
                self.alice, self.alice_muk, scopes=[UnlockScope.KEY_MANAGE, UnlockScope.KEY_SIGN]
            ) as rot_ctx:
                _ = generate_user_keypair(self.alice.pk, KeyPurpose.SIGNING, rot_ctx, rotate=True)
                with self.assertRaises(RevokedError):
                    unlock_private_key(
                        self.alice.pk,
                        sign_ref.key_id,
                        KeyPurpose.SIGNING,
                        rot_ctx,
                        allow_retired=True,
                    )
