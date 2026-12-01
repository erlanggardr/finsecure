# `key_management` — Cryptography & Key Management (Person 2)

Provides the cryptographic foundation for **Assignment 2** (consent-based secure sharing with AES-256-GCM, MUK key wrapping, and RSA-3072 OAEP key envelopes) and **Assignment 3** (owner-controlled RSA-3072 signing key lifecycle and in-memory certificate-bound signing handles), while preserving **Assignment 1** (`vault/`) untouched.

---

## 1. Assignment 1 Audit Summary (`vault/`)

Before designing `key_management/`, the existing Assignment 1 crypto layer was audited:

- **`vault/keys.py`**:
  - KEK derivation: PBKDF2-HMAC-SHA256 (`hashlib.pbkdf2_hmac`), `SALT_SIZE = 16`, `KEK_ITERATIONS = 200_000`, `dklen = 32`.
  - MUK wrapping: AES-256-GCM (`Crypto.Cipher.AES`, 12-byte nonce + 16-byte tag) with AAD `vault-muk-v1|<user_id>`.
  - Per-object DEK wrapping: `wrap_dek` / `unwrap_dek` under MUK with AAD `vault-record-v1|<user_id>|<record_id>|<category>`.
- **`vault/models.py`**:
  - `UserKey` stores `kdf_salt`, `wrapped_muk`, and `kdf_iterations` per user.
  - `StoredObject` stores sealed records (`wrapped_dek`, `digest`, `meta`, and AES/DES/RC4 blobs).
- **`vault/keyring.py` & `vault/service.py`**:
  - Unlocked MUK is kept in server memory (`Keyring`) indexed by `request.session.session_key` with sliding TTL (`VAULT_KEY_TTL_SECONDS = 3600`), cleared on logout (`vault/signals.py`).
  - `service.change_password` unlocks the existing MUK with `old_password` and re-wraps the **same MUK** under the new password (`keys.rewrap_muk`), preserving decryptability of all MUK-wrapped keys (DEKs, SSKs, and `UserKeyPair` private keys).
- **Compatibility rule**: `vault/` files were left unmodified; `UnlockContext` bridges `vault.service.get_muk(request)` and `vault.keys.unlock_muk(...)` into `key_management`.

---

## 2. Public Facade (`key_management.services`)

Import all stable symbols from `key_management.services`:

### Primitives & Key Wrapping
- `generate_share_key() -> bytes` — Fresh CSPRNG 32-byte (256-bit) SSK.
- `encrypt_aead(key: bytes, plaintext: bytes, aad: bytes) -> AeadBlob` — AES-256-GCM with fresh 12-byte nonce (`secrets.token_bytes(12)`), version=1.
- `decrypt_aead(key: bytes, blob: AeadBlob, aad: bytes) -> bytes` — Validates version/algorithm/sizes and authenticates tag + AAD.
- `wrap_for_user(user_id, purpose, raw_key: bytes, unlock_context: UnlockContext, aad: bytes) -> WrappedBlob`
- `unwrap_for_user(user_id, purpose, wrapped: WrappedBlob, unlock_context: UnlockContext, aad: bytes) -> bytes`

### Asymmetric RSA-3072 Lifecycle
- `generate_user_keypair(user_id, purpose, unlock_context, *, rotate=True) -> PublicKeyRef`
- `import_user_keypair(user_id, purpose, private_pem, password, unlock_context, *, expected_public_pem=None, rotate=True) -> PublicKeyRef`
- `get_active_public_key(user_id, purpose) -> PublicKeyRef`
- `get_public_key_by_id(key_id, *, expected_user_id=None, expected_purpose=None, allow_retired=True) -> PublicKeyRef`
- `list_user_public_keys(user_id, purpose=None) -> list[PublicKeyRef]`
- `unlock_private_key(user_id, key_id, purpose, unlock_context, *, allow_retired=None, handle_ttl_seconds=120.0) -> PrivateKeyHandle`
- `verify_signing_key_certificate(private_key_handle, certificate) -> str`

### RSA-OAEP Key Envelopes
- `make_envelope(ssk, public_key_ref, grant_id, owner_id, recipient_id, expires_at, *, now=None) -> KeyEnvelope`
- `open_envelope(envelope, private_key_handle, expected_grant_id, expected_recipient_id, *, expected_owner_id=None, expected_expires_at=None, expected_envelope_sha256=None, now=None) -> bytes`
- `open_and_rewrap_envelope(envelope, private_key_handle, unlock_context, expected_grant_id, expected_recipient_id, rewrap_aad, ...) -> WrappedBlob`
- `parse_envelope(raw) -> KeyEnvelope`

### Canonical AAD & Timestamp Helpers
- `build_shared_document_aad(grant_id, original_version_id, shared_item_id, recipient_id, *, algorithm_version=1) -> bytes`
- `build_share_key_wrap_aad(grant_id, user_id, role) -> bytes` (`role` in `{"owner", "recipient"}`)
- `canonical_aad(context: str, **fields) -> bytes`
- `canonical_utc_iso(value: datetime | str) -> str` — Strict UTC `YYYY-MM-DDTHH:MM:SSZ`.

---

## 3. `UnlockContext`, Scopes, and Key Rotation Policy

- `UnlockContext` binds a transient MUK in memory to a single `user_id`, a `frozenset[UnlockScope]`, and a short monotonic TTL (`DEFAULT_TTL_SECONDS = 300`, max `900`).
- **Scopes (`UnlockScope`)**:
  - `KEY_WRAP` (`"key_wrap"`): wrap/unwrap SSKs under MUK.
  - `KEY_MANAGE` (`"key_manage"`): generate or import RSA-3072 key pairs.
  - `KEY_SHARE_UNWRAP` (`"key_share_unwrap"`): unlock `SHARING` private keys to open envelopes.
  - `KEY_SIGN` (`"key_sign"`): unlock `SIGNING` private keys. **Not** included in `DEFAULT_UNLOCK_SCOPES`; callers must explicitly request `UnlockScope.KEY_SIGN` (e.g. via `UnlockContext.from_password` or `UnlockContext.from_request(..., scopes=[UnlockScope.KEY_SIGN])`).
- **Key Rotation Policy**:
  - One `ACTIVE` key per `(user, purpose)` enforced by partial DB `UniqueConstraint`.
  - Rotating (`rotate=True`) atomically marks the previous active key `RETIRED` with `retired_at` set, keeping the historical row intact.
  - Retired `SHARING` keys remain unlockable (`allow_retired=True` default for `SHARING`) so recipients can open historical envelopes referencing `recipient_key_id`.
  - Retired `SIGNING` keys keep their public key retrievable for verifying historical PDFs, but cannot be unlocked for new signing (`allow_retired=False` default for `SIGNING` -> raises `RevokedError`).

---

## 4. Shared Error Vocabulary (`ErrorCode` -> Suggested HTTP Mapping for P1)

| `ErrorCode` | Exception | Suggested HTTP Status |
|---|---|---|
| `FORBIDDEN` | `ForbiddenError` | `403 Forbidden` |
| `NOT_FOUND` | `NotFoundError` | `404 Not Found` |
| `LOCKED` | `LockedError` | `401 Unauthorized` or `423 Locked` |
| `INVALID_INPUT` | `InvalidInputError` | `400 Bad Request` |
| `KEY_NOT_FOUND` | `KeyNotFoundError` | `404 Not Found` or `409 Conflict` |
| `KEY_MISMATCH` | `KeyMismatchError` | `400 Bad Request` or `409 Conflict` |
| `INTEGRITY_FAILED` | `IntegrityFailedError` | `409 Conflict` or `422 Unprocessable Entity` |
| `EXPIRED` | `ExpiredError` | `410 Gone` or `403 Forbidden` |
| `REVOKED` | `RevokedError` | `403 Forbidden` or `410 Gone` |
| `CONFLICT` | `ConflictError` | `409 Conflict` |
| `UNSUPPORTED_PDF` | `UnsupportedPdfError` | `415 Unsupported Media Type` / `400` |
| `SIGNATURE_INVALID` | `SignatureInvalidError` | `422 Unprocessable Entity` |

---

## 5. Integration Snippets

### P1 (Request Unlock & Safe Error Mapping)
```python
from key_management.services import CryptoError, UnlockContext, UnlockScope

with UnlockContext.from_request(request, scopes=[UnlockScope.KEY_WRAP, UnlockScope.KEY_SHARE_UNWRAP]) as ctx:
    ...
```

### P3 (Grant SSK, Document AEAD, Envelope Export & Import)
```python
from key_management.services import (
    WrapPurpose,
    build_share_key_wrap_aad,
    build_shared_document_aad,
    decrypt_aead,
    encrypt_aead,
    generate_share_key,
    get_active_public_key,
    make_envelope,
    open_and_rewrap_envelope,
    unlock_private_key,
    unwrap_for_user,
    wrap_for_user,
)

# 1. Owner approves grant
ssk = generate_share_key()
owner_wrap_aad = build_share_key_wrap_aad(grant_id, owner.pk, "owner")
owner_wrapped_ssk = wrap_for_user(owner.pk, WrapPurpose.SHARE_KEY_OWNER, ssk, owner_ctx, owner_wrap_aad)

doc_aad = build_shared_document_aad(grant_id, original_version_id, shared_item_id, recipient.pk)
doc_blob = encrypt_aead(ssk, plaintext_bytes, doc_aad)

recipient_pub = get_active_public_key(recipient.pk, "SHARING")
envelope = make_envelope(ssk, recipient_pub, grant_id, owner.pk, recipient.pk, expires_at)

# 2. Recipient imports envelope in authenticated session
with unlock_private_key(recipient.pk, envelope.recipient_key_id, "SHARING", recipient_ctx) as priv_handle:
    rec_wrap_aad = build_share_key_wrap_aad(grant_id, recipient.pk, "recipient")
    rec_wrapped_ssk = open_and_rewrap_envelope(
        envelope.to_json(),
        priv_handle,
        recipient_ctx,
        expected_grant_id=grant_id,
        expected_recipient_id=recipient.pk,
        rewrap_aad=rec_wrap_aad,
        expected_owner_id=owner.pk,
        expected_expires_at=grant_expires_at,
    )

# 3. Recipient reads authorized shared document
ssk_recovered = unwrap_for_user(recipient.pk, WrapPurpose.SHARE_KEY_RECIPIENT, rec_wrapped_ssk, recipient_ctx, rec_wrap_aad)
plaintext = decrypt_aead(ssk_recovered, doc_blob, doc_aad)
```

### P4 (Signing Key Unlock, Certificate Binding, & In-Memory Signer)
```python
from cryptography.hazmat.primitives import serialization
from key_management.services import (
    KeyPurpose,
    UnlockContext,
    UnlockScope,
    get_active_public_key,
    unlock_private_key,
    verify_signing_key_certificate,
)

# Explicit KEY_SIGN scope is required to unlock SIGNING private keys
with UnlockContext.from_password(user, password, scopes=[UnlockScope.KEY_SIGN]) as sign_ctx:
    pub_ref = get_active_public_key(user.pk, KeyPurpose.SIGNING)
    with unlock_private_key(user.pk, pub_ref.key_id, KeyPurpose.SIGNING, sign_ctx) as signing_handle:
        verify_signing_key_certificate(signing_handle, certificate)
        # Compatible with P4's pyhanko SimpleSigner adapter (in-memory DER PKCS#8):
        pkcs8_der = signing_handle.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
```

---

## 6. Supported Formats, Failures, and Security Limitations

- **Supported Formats**:
  - AEAD: `AES-256-GCM` (`version=1`), 12-byte CSPRNG nonce, 16-byte authentication tag, max plaintext 64 MiB.
  - Asymmetric keys: `RSA-3072` (`e=65537`), public SPKI PEM + SHA-256 hex fingerprint, PKCS#8 DER encrypted with MUK under `AES-256-GCM`.
  - Key import: PKCS#8 or PKCS#1 PEM (unencrypted or passphrase-encrypted); weaker keys (<3072-bit RSA, EC, Ed25519) are rejected without DB mutation.
  - Envelopes: canonical UTF-8 JSON (`v=1`, `alg="RSA-OAEP-3072-SHA256"`, `<= 8192` bytes, strict canonical Base64, exact UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`).
- **Trust Boundary**: This Django application is **not end-to-end encrypted against the server**. Authorized server-side services transiently hold plaintext and unlocked MUKs/SSKs/private keys in server RAM to serve authenticated requests. Confidentiality and integrity protect against unauthorized users, forged/replayed envelopes, and ciphertext-at-rest disclosure.
- **Python Memory Zeroization**: CPython `bytes` objects are immutable and garbage-collected; dropping local references (`del muk`, `close()`) limits logical lifetime, but Python cannot guarantee physical RAM scrubbing.
- **Password Reset / Recovery**: Because MUKs are protected by the user's password-derived KEK (`vault.keys`), an administrative password reset without the old password renders previously MUK-wrapped keys (DEKs, SSKs, `UserKeyPair` private keys) inaccessible rather than bypassing encryption.
