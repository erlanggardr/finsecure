"""Tests C8, C9, C10: RSA-3072 OAEP key envelopes, tamper/malformed input, and replay rejection."""

import base64
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from django.contrib.auth import get_user_model
from django.test import TestCase

from key_management.services import (
    ENVELOPE_ALGORITHM,
    ENVELOPE_VERSION,
    ExpiredError,
    ForbiddenError,
    IntegrityFailedError,
    InvalidInputError,
    KeyEnvelope,
    KeyMismatchError,
    KeyPurpose,
    KeyStatus,
    PublicKeyRef,
    RevokedError,
    UnlockContext,
    WrapPurpose,
    WrappedBlob,
    build_share_key_wrap_aad,
    generate_share_key,
    generate_user_keypair,
    make_envelope,
    open_and_rewrap_envelope,
    open_envelope,
    unlock_private_key,
    unwrap_for_user,
)


class KeyEnvelopeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.alice = User.objects.create_user(username="alice_env", password="pw1")
        cls.bob = User.objects.create_user(username="bob_env", password="pw2")
        cls.carol = User.objects.create_user(username="carol_env", password="pw3")
        cls.alice_muk = generate_share_key()
        cls.bob_muk = generate_share_key()
        cls.carol_muk = generate_share_key()

        with UnlockContext.from_muk(cls.bob.pk, cls.bob_muk) as bob_ctx:
            cls.bob_share_ref = generate_user_keypair(cls.bob.pk, KeyPurpose.SHARING, bob_ctx)
            cls.bob_sign_ref = generate_user_keypair(cls.bob.pk, KeyPurpose.SIGNING, bob_ctx)
        with UnlockContext.from_muk(cls.carol.pk, cls.carol_muk) as carol_ctx:
            cls.carol_share_ref = generate_user_keypair(cls.carol.pk, KeyPurpose.SHARING, carol_ctx)

    def _future_expiry(self, hours: int = 24) -> datetime:
        return datetime.now(timezone.utc) + timedelta(hours=hours)

    def test_c8_envelope_roundtrip_and_rewrap_under_recipient_muk(self):
        ssk = generate_share_key()
        expires = self._future_expiry()
        env = make_envelope(ssk, self.bob_share_ref, "grant-8", self.alice.pk, self.bob.pk, expires)

        env_dict = env.to_dict()
        self.assertEqual(
            set(env_dict.keys()),
            {"v", "alg", "grant_id", "owner_id", "recipient_id", "recipient_key_id", "expires_at", "wrapped_ssk"},
        )
        self.assertEqual(env_dict["v"], ENVELOPE_VERSION)
        self.assertEqual(env_dict["alg"], ENVELOPE_ALGORITHM)
        self.assertEqual(len(env.wrapped_ssk), 384)
        self.assertTrue(env_dict["expires_at"].endswith("Z"))

        env_json = env.to_json()
        expected_digest = env.sha256_digest()

        with UnlockContext.from_muk(self.bob.pk, self.bob_muk) as bob_ctx:
            with unlock_private_key(self.bob.pk, self.bob_share_ref.key_id, KeyPurpose.SHARING, bob_ctx) as bob_priv:
                opened_ssk = open_envelope(
                    env_json,
                    bob_priv,
                    expected_grant_id="grant-8",
                    expected_recipient_id=self.bob.pk,
                    expected_owner_id=self.alice.pk,
                    expected_expires_at=expires,
                    expected_envelope_sha256=expected_digest,
                )
                self.assertEqual(opened_ssk, ssk)

                rewrap_aad = build_share_key_wrap_aad("grant-8", self.bob.pk, "recipient")
                wrapped_blob = open_and_rewrap_envelope(
                    env_json,
                    bob_priv,
                    bob_ctx,
                    expected_grant_id="grant-8",
                    expected_recipient_id=self.bob.pk,
                    rewrap_aad=rewrap_aad,
                    expected_owner_id=self.alice.pk,
                    expected_expires_at=expires,
                    expected_envelope_sha256=expected_digest,
                )
                self.assertIsInstance(wrapped_blob, WrappedBlob)
                self.assertEqual(
                    unwrap_for_user(self.bob.pk, WrapPurpose.SHARE_KEY_RECIPIENT, wrapped_blob, bob_ctx, rewrap_aad),
                    ssk,
                )

    def test_c9_rejects_wrong_recipient_key_altered_header_malformed_b64_and_tamper(self):
        ssk = generate_share_key()
        expires = self._future_expiry()
        env = make_envelope(ssk, self.bob_share_ref, "grant-9", self.alice.pk, self.bob.pk, expires)
        env_dict = env.to_dict()

        # Wrong public key purpose or retired status or substituted PEM in make_envelope
        with self.assertRaises(KeyMismatchError):
            make_envelope(ssk, self.bob_sign_ref, "grant-9", self.alice.pk, self.bob.pk, expires)
        with self.assertRaises(KeyMismatchError):
            make_envelope(ssk, self.carol_share_ref, "grant-9", self.alice.pk, self.bob.pk, expires)
        retired_ref = replace(self.bob_share_ref, status=KeyStatus.RETIRED.value)
        with self.assertRaises(RevokedError):
            make_envelope(ssk, retired_ref, "grant-9", self.alice.pk, self.bob.pk, expires)
        swapped_pem_ref = PublicKeyRef(
            key_id=self.bob_share_ref.key_id,
            user_id=self.bob_share_ref.user_id,
            purpose=self.bob_share_ref.purpose,
            public_pem=self.carol_share_ref.public_pem,
            fingerprint=self.bob_share_ref.fingerprint,
            status=KeyStatus.ACTIVE.value,
        )
        with self.assertRaises(IntegrityFailedError):
            make_envelope(ssk, swapped_pem_ref, "grant-9", self.alice.pk, self.bob.pk, expires)

        non_ascii_fp_ref = replace(self.bob_share_ref, fingerprint="é" * 64)
        with self.assertRaises(IntegrityFailedError):
            make_envelope(ssk, non_ascii_fp_ref, "grant-9", self.alice.pk, self.bob.pk, expires)

        # Carol tries to open Bob's envelope
        with UnlockContext.from_muk(self.carol.pk, self.carol_muk) as carol_ctx:
            with unlock_private_key(
                self.carol.pk, self.carol_share_ref.key_id, KeyPurpose.SHARING, carol_ctx
            ) as carol_priv:
                with self.assertRaises(ForbiddenError):
                    open_envelope(env, carol_priv, "grant-9", self.carol.pk)
                with self.assertRaises(ForbiddenError):
                    open_envelope(env, carol_priv, "grant-9", self.bob.pk)

        with UnlockContext.from_muk(self.bob.pk, self.bob_muk) as bob_ctx:
            with unlock_private_key(
                self.bob.pk, self.bob_share_ref.key_id, KeyPurpose.SHARING, bob_ctx
            ) as bob_priv:
                # Altered header fields in JSON
                altered_cases = [
                    ("v", 2, InvalidInputError),
                    ("v", True, InvalidInputError),
                    ("alg", "RSA-PKCS1v15", InvalidInputError),
                    ("grant_id", "grant-other", KeyMismatchError),
                    ("owner_id", str(self.carol.pk), IntegrityFailedError),
                    ("recipient_id", str(self.carol.pk), ForbiddenError),
                    ("recipient_key_id", self.carol_share_ref.key_id, KeyMismatchError),
                    ("expires_at", self._future_expiry(48).strftime("%Y-%m-%dT%H:%M:%SZ"), IntegrityFailedError),
                ]
                for field, value, exc_cls in altered_cases:
                    with self.subTest(field=field):
                        mutated = dict(env_dict)
                        mutated[field] = value
                        with self.assertRaises(exc_cls):
                            open_envelope(mutated, bob_priv, "grant-9", self.bob.pk)

                # Missing / extra / oversized / malformed JSON / bad Base64
                missing = dict(env_dict)
                del missing["owner_id"]
                with self.assertRaises(InvalidInputError):
                    open_envelope(missing, bob_priv, "grant-9", self.bob.pk)

                extra = dict(env_dict)
                extra["admin"] = True
                with self.assertRaises(InvalidInputError):
                    open_envelope(extra, bob_priv, "grant-9", self.bob.pk)

                oversized = json.dumps({**env_dict, "pad": "A" * 9000})
                with self.assertRaises(InvalidInputError):
                    open_envelope(oversized, bob_priv, "grant-9", self.bob.pk)

                bad_b64 = dict(env_dict)
                bad_b64["wrapped_ssk"] = env_dict["wrapped_ssk"] + " "
                with self.assertRaises(InvalidInputError):
                    open_envelope(bad_b64, bob_priv, "grant-9", self.bob.pk)

                short_ct = dict(env_dict)
                short_ct["wrapped_ssk"] = base64.b64encode(b"too-short").decode("ascii")
                with self.assertRaises(InvalidInputError):
                    open_envelope(short_ct, bob_priv, "grant-9", self.bob.pk)

                # Tamper RSA ciphertext bit -> IntegrityFailedError
                ct_bytes = bytearray(env.wrapped_ssk)
                ct_bytes[100] ^= 0x40
                tampered_ct = dict(env_dict)
                tampered_ct["wrapped_ssk"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
                with self.assertRaises(IntegrityFailedError):
                    open_envelope(tampered_ct, bob_priv, "grant-9", self.bob.pk)

    def test_c10_rejects_replay_wrong_grant_wrong_expiry_and_expired_envelopes(self):
        now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        expires = now + timedelta(hours=4)
        ssk = generate_share_key()

        # Cannot create already-expired envelope
        with self.assertRaises(ExpiredError):
            make_envelope(ssk, self.bob_share_ref, "grant-10", self.alice.pk, self.bob.pk, now - timedelta(seconds=1), now=now)

        env = make_envelope(ssk, self.bob_share_ref, "grant-10", self.alice.pk, self.bob.pk, expires, now=now)
        issued_sha = env.sha256_digest()

        with UnlockContext.from_muk(self.bob.pk, self.bob_muk) as bob_ctx:
            with unlock_private_key(
                self.bob.pk, self.bob_share_ref.key_id, KeyPurpose.SHARING, bob_ctx
            ) as bob_priv:
                # Replay for a different grant_id
                with self.assertRaises(KeyMismatchError):
                    open_envelope(env, bob_priv, "grant-replayed", self.bob.pk, now=now)

                # Wrong authoritative owner
                with self.assertRaises(KeyMismatchError):
                    open_envelope(env, bob_priv, "grant-10", self.bob.pk, expected_owner_id=self.carol.pk, now=now)

                # Wrong authoritative expiry
                with self.assertRaises(KeyMismatchError):
                    open_envelope(
                        env,
                        bob_priv,
                        "grant-10",
                        self.bob.pk,
                        expected_expires_at=expires + timedelta(hours=1),
                        now=now,
                    )

                # Wrong or non-ASCII envelope SHA-256 digest
                for bad_sha in ("f" * 64, "é" * 64):
                    with self.assertRaises(IntegrityFailedError):
                        open_envelope(
                            env,
                            bob_priv,
                            "grant-10",
                            self.bob.pk,
                            expected_envelope_sha256=bad_sha,
                            now=now,
                        )

                # Non-canonical expiry string rejected
                with self.assertRaises(InvalidInputError):
                    open_envelope(
                        {**env.to_dict(), "expires_at": "2026-12-01T16:00:00+00:00"},
                        bob_priv,
                        "grant-10",
                        self.bob.pk,
                        now=now,
                    )

                # Expired at or past expires_at
                with self.assertRaises(ExpiredError):
                    open_envelope(env, bob_priv, "grant-10", self.bob.pk, expected_envelope_sha256=issued_sha, now=expires)
                with self.assertRaises(ExpiredError):
                    open_envelope(env, bob_priv, "grant-10", self.bob.pk, now=expires + timedelta(minutes=1))
