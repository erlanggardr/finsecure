# `sharing` & `vault.versions` — Secure Sharing, Consent, and Immutable Versions (Person 3)

Implements the business-logic, authorization, private ciphertext storage, audit, and immutable document-version layer for **Assignment 2** (consent-based secure document sharing) and **Assignment 3** (encrypted signed PDF version persistence), while preserving **Assignment 1** (`vault/`) behavior and data intact.

## 1. Public Service Facade

Import backend services from `sharing.services` (and version helpers from `vault.versions`):

- `request_share(actor, borrower_id, item_ids, loan_id, reason) -> RequestDTO`
- `cancel_share_request(actor, request_id, *, now=None) -> RequestDTO`
- `decide_share(actor, request_id, decision, approved_version_ids, expires_at, unlock_context, *, now=None) -> GrantDTO | None`
- `export_envelope(actor, grant_id, unlock_context, *, now=None) -> KeyEnvelope`
- `import_envelope(actor, envelope, unlock_context, *, now=None) -> GrantDTO`
- `get_shared_document(actor, grant_id, shared_item_id, unlock_context, *, now=None) -> DocumentBytes`
- `revoke_share(actor, grant_id, *, now=None) -> GrantDTO`
- `read_owned_version(actor, version_id, unlock_context) -> DocumentBytes`
- `save_signed_version(actor, original_version_id, pdf_bytes, unlock_context, *, idempotency_key=None) -> VersionDTO`

Scoped non-secret selectors live in `sharing.selectors`:

- `list_requestable_versions_for_officer(actor, borrower_id, loan_id)`
- `list_borrower_requests(actor, *, state=None)` / `list_officer_requests(actor, *, state=None)`
- `get_request_for_actor(actor, request_id)`
- `list_owner_grants(actor, *, include_inactive=True, now=None)` / `list_recipient_grants(actor, *, include_inactive=True, now=None)`
- `get_grant_for_actor(actor, grant_id, *, now=None)`
- `list_grant_items_for_actor(actor, grant_id, *, now=None)`
- `list_audit_events_for_actor(actor, *, grant_id=None, request_id=None, limit=100)`
- `list_owned_versions(actor, *, logical_document_id=None, category=None, pdf_only=False, unlock_context=None)`

Services enforce scoped access, object ownership and state transitions at the application layer. PDF-only listings require an owner unlock. Authorized listings decrypt the stored filename and MIME type from vault metadata.

## 2. Schema and Migration Ownership

- **`vault`**:
  - `DocumentVersion`: immutable version pointer (`logical_document_id`, `ordinal`, `parent_version`, `stored_object`, `is_signed`, `idempotency_key`). Pre-existing Assignment 1 `StoredObject` rows are adapted as `ordinal=1` without decrypting or modifying original bytes.
  - `SignedVersionMetadata`: immutable display-only cache of P4 signer metadata (`signer_fingerprint`, `signature_field_name`, `signed_at_claimed`). Verification always parses decrypted PDF bytes. The signing time is a claim with no independently verified timestamp.
- **`sharing`**:
  - `LoanOfficerAssignment`, `ShareRequest`, `RequestedItem`, `ShareGrant`, `SharedItem`, `RecipientKeyImport`, `ShareAuditEvent`.
  - No raw KEK, MUK, DEK, SSK, private key, or document body is stored in the database or audit records. Shared copies retain attachment names and MIME types as grant metadata.

## 3. State Machine and Access Control

- `ShareRequest`: `PENDING -> APPROVED` (creates one `ShareGrant`), `PENDING -> REJECTED`, or `PENDING -> CANCELLED` (requester only).
- `ShareGrant`: stored state `ACTIVE` or `REVOKED`. Effective `EXPIRED` state is derived dynamically on every operation from UTC `now >= expires_at` without relying on a background job. Revoked or expired grants never return to active.
- Every `get_shared_document` call re-validates actor identity, loan assignment policy, grant state, expiry (checked again before returning bytes), matching `RecipientKeyImport`, unlock context, authoritative AAD reconstruction, and full AES-256-GCM tag verification.
- Document versions referenced by requests or signed child versions are protected from deletion.
- Officer assignments require a submitted vault loan owned by the borrower. Authority ends if the loan is withdrawn.
- Revocation and expiry block all future server-mediated access; copies already downloaded by an authorized recipient remain outside system control.

## 4. Private Ciphertext Storage and Trust Boundary

- Shared AES-256-GCM ciphertexts are written atomically under `SHARING_STORAGE_ROOT` (`sharing_vault_data/` by default) with opaque paths and no public URL mapping.
- Ciphertext staging occurs before the DB publication transaction. If staging, crypto, or DB commit fails—or a concurrent decision wins—all staged blobs are deleted so no orphaned files or half-active grants remain.
- Server trust boundary: this Django backend transiently holds decrypted bytes and unlocked keys in server memory while servicing authenticated requests. Confidentiality and integrity protect against unauthorized users, forged/replayed key envelopes, and ciphertext-at-rest disclosure.

## 5. Database Concurrency Notes (SQLite vs PostgreSQL)

- State transitions (`decide_share`, `cancel_share_request`, `export_envelope`, `import_envelope`, `revoke_share`) and version ordinal allocation (`save_signed_version`) use `transaction.atomic()`, `select_for_update()` when supported by the active backend, conditional `UPDATE ... WHERE state='PENDING'` checks, and database unique constraints (`OneToOneField` on `ShareGrant.request`, `UniqueConstraint` on `(logical_document_id, ordinal)`, `(grant, recipient)`, `(grant, source_version_uid)`, and `(grant, nonce)`).
- **SQLite (default dev DB)**: SQLite does not implement row-level `SELECT ... FOR UPDATE`; write concurrency is serialized at the database file level. Conditional `UPDATE` row-count verification and unique constraints prevent duplicate grants, double approvals, and duplicate ordinals under SQLite, though high write contention can raise `OperationalError: database is locked`.
- **PostgreSQL (Docker/production DB)**: supports true row-level `SELECT ... FOR UPDATE` locks in addition to the conditional updates and unique constraints.

## 6. Integration Points (P1, P2, P4)

- **P1 (`accounts/`, `lending/`, views)**: call `sharing.services` and `sharing.selectors` directly; map `CryptoError.code` to HTTP status codes; an optional `settings.SHARING_LOAN_AUTH_POLICY` can replace the assignment lookup after checking the submitted loan.
- **P2 (`key_management/`)**: `sharing.crypto.KeyManagementBackend` delegates directly to `key_management.services` with zero production stubs. If `key_management` is missing in production, calls fail with `ImproperlyConfigured`.
- **P4 (`signatures/`)**: call `read_owned_version` to obtain exact owned PDF bytes, sign via P4 `sign_pdf`, and persist via `save_signed_version`. This boundary verifies the embedded owner signature and its direct relationship to the original revision, derives signature metadata internally, and stores the exact signed bytes with a fresh DEK. Existing grants retain their original scope.
