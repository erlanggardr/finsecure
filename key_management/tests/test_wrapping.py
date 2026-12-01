"""Tests C5 & C15: MUK wrapping/unwrapping, actor/scope isolation, and UnlockContext expiry."""

from django.contrib.auth import get_user_model
from django.test import TestCase

from key_management.services import (
    ForbiddenError,
    IntegrityFailedError,
    InvalidInputError,
    KeyMismatchError,
    LockedError,
    UnlockContext,
    UnlockScope,
    WrapPurpose,
    WrappedBlob,
    build_share_key_wrap_aad,
    generate_share_key,
    unwrap_for_user,
    wrap_for_user,
)
from vault.tests.support import login, new_client, no_manifest, signup


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now


class MukWrappingAndUnlockTests(TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.alice_muk = generate_share_key()
        self.bob_muk = generate_share_key()
        self.alice_id = 101
        self.bob_id = 202

    def test_c5_wrap_and_unwrap_correct_user_scope_and_aad(self):
        ssk = generate_share_key()
        aad = build_share_key_wrap_aad("grant-5", self.alice_id, "owner")
        with UnlockContext.from_muk(self.alice_id, self.alice_muk, clock=self.clock) as ctx:
            wrapped = wrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, ssk, ctx, aad)
            self.assertIsInstance(wrapped, WrappedBlob)
            recovered = unwrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, wrapped, ctx, aad)
            self.assertEqual(recovered, ssk)

            # Serialize/deserialize WrappedBlob
            reloaded = WrappedBlob.from_json(wrapped.to_json())
            self.assertEqual(
                unwrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, reloaded, ctx, aad),
                ssk,
            )

    def test_c5_rejects_wrong_user_wrong_scope_wrong_aad_wrong_purpose_and_tamper(self):
        ssk = generate_share_key()
        aad = build_share_key_wrap_aad("grant-5", self.alice_id, "owner")

        with UnlockContext.from_muk(self.alice_id, self.alice_muk, clock=self.clock) as alice_ctx:
            wrapped = wrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, ssk, alice_ctx, aad)

            # Wrong actor context
            with UnlockContext.from_muk(self.bob_id, self.bob_muk, clock=self.clock) as bob_ctx:
                with self.assertRaises(ForbiddenError):
                    unwrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, wrapped, bob_ctx, aad)
                with self.assertRaises(IntegrityFailedError):
                    # Even if caller passes bob_id, bob's MUK + AAD mismatch rejects
                    unwrap_for_user(self.bob_id, WrapPurpose.SHARE_KEY_OWNER, wrapped, bob_ctx, aad)

            # Wrong scope (no KEY_WRAP)
            with UnlockContext.from_muk(
                self.alice_id,
                self.alice_muk,
                scopes=[UnlockScope.KEY_SIGN],
                clock=self.clock,
            ) as sign_only_ctx:
                with self.assertRaises(ForbiddenError):
                    wrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, ssk, sign_only_ctx, aad)
                with self.assertRaises(ForbiddenError):
                    unwrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, wrapped, sign_only_ctx, aad)

            # Wrong purpose
            with self.assertRaises(KeyMismatchError):
                unwrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_RECIPIENT, wrapped, alice_ctx, aad)

            # Wrong AAD
            bad_aad = build_share_key_wrap_aad("grant-999", self.alice_id, "owner")
            with self.assertRaises(IntegrityFailedError):
                unwrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, wrapped, alice_ctx, bad_aad)

            # Tampered wrapped ciphertext
            tampered_ct = bytearray(wrapped.ciphertext_and_tag)
            tampered_ct[-1] ^= 0xFF
            bad_wrapped = WrappedBlob(
                version=wrapped.version,
                algorithm=wrapped.algorithm,
                purpose=wrapped.purpose,
                nonce=wrapped.nonce,
                ciphertext_and_tag=bytes(tampered_ct),
            )
            with self.assertRaises(IntegrityFailedError):
                unwrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, bad_wrapped, alice_ctx, aad)

    def test_c15_unlock_context_expiry_close_and_actor_change(self):
        ssk = generate_share_key()
        aad = build_share_key_wrap_aad("grant-15", self.alice_id, "owner")
        ctx = UnlockContext.from_muk(self.alice_id, self.alice_muk, ttl_seconds=60.0, clock=self.clock)
        wrapped = wrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, ssk, ctx, aad)

        # Still valid at t + 59s
        self.clock.now += 59.0
        self.assertFalse(ctx.is_expired)
        self.assertEqual(unwrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, wrapped, ctx, aad), ssk)

        # Expired at t + 60s
        self.clock.now += 1.0
        self.assertTrue(ctx.is_expired)
        with self.assertRaises(LockedError):
            unwrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, wrapped, ctx, aad)
        self.assertTrue(ctx.is_closed)

        # Explicit close via context manager
        with UnlockContext.from_muk(self.alice_id, self.alice_muk, clock=self.clock) as scoped_ctx:
            self.assertFalse(scoped_ctx.is_closed)
        self.assertTrue(scoped_ctx.is_closed)
        with self.assertRaises(LockedError):
            unwrap_for_user(self.alice_id, WrapPurpose.SHARE_KEY_OWNER, wrapped, scoped_ctx, aad)

        # Invalid TTL bounds (including NaN and infinity)
        for bad_ttl in (0, -1, 901, float("nan"), float("inf"), float("-inf"), True):
            with self.subTest(bad_ttl=bad_ttl):
                with self.assertRaises(InvalidInputError):
                    UnlockContext.from_muk(self.alice_id, self.alice_muk, ttl_seconds=bad_ttl)

        # WrappedBlob.from_json rejects invalid UTF-8 bytes with InvalidInputError
        with self.assertRaises(InvalidInputError):
            WrappedBlob.from_json(b"\xff\xfe\xfd")

        # normalize_id canonicalizes uppercase UUID strings to lowercase
        from key_management.types import normalize_id

        upper_uuid = "550E8400-E29B-41D4-A716-446655440000"
        self.assertEqual(normalize_id(upper_uuid), upper_uuid.lower())

    @no_manifest
    def test_c15_request_unlock_context_invalidated_on_logout_and_password_unlock(self):
        client = new_client()
        signup(client, "alice_ctx", "StrongPass!123")
        user = get_user_model().objects.get(username="alice_ctx")

        # Wrong password rejected
        with self.assertRaises(LockedError):
            UnlockContext.from_password(user, "WrongPassword!")

        # Correct password succeeds
        with UnlockContext.from_password(user, "StrongPass!123") as pw_ctx:
            ssk = generate_share_key()
            aad = build_share_key_wrap_aad("grant-req", user.pk, "owner")
            wrapped = wrap_for_user(user.pk, WrapPurpose.SHARE_KEY_OWNER, ssk, pw_ctx, aad)

        # Request-bound context works while logged in, fails after logout
        login(client, "alice_ctx", "StrongPass!123")
        req = client.get("/").wsgi_request
        req_ctx = UnlockContext.from_request(req)
        self.assertEqual(
            unwrap_for_user(user.pk, WrapPurpose.SHARE_KEY_OWNER, wrapped, req_ctx, aad),
            ssk,
        )

        client.post("/accounts/logout/")
        with self.assertRaises(LockedError):
            unwrap_for_user(user.pk, WrapPurpose.SHARE_KEY_OWNER, wrapped, req_ctx, aad)
