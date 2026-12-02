# Assignment 3 PDF signatures

FinSecure signs a selected PDF vault version for its authenticated owner. The owner confirms their password and can explicitly authorize creating a `SIGNING` key if one is missing. The vault saves the verified signed output as a new encrypted version and keeps the original available.

## Signing and verification

1. `services.py` checks ownership and unlocks a short-lived signing handle. The public X.509 certificate is selected or issued for that key.
2. `pdf_signer.py` appends a signature field in a PDF incremental update. It records the `/Contents` placeholder positions, fills `/ByteRange`, hashes the covered PDF bytes, and embeds detached CMS `SignedData` with the `adbe.pkcs7.detached` subfilter.
3. `cms_signature.py` places the document digest in `messageDigest` and signs the DER encoding of the CMS signed attributes. `key_management/rsa_signature.py` encodes `DigestInfo` with SHA-256 and implements the RSA signing and verification operations defined by PKCS #1.
4. `pdf_signature_validation.py` checks byte coverage and the actual location of `/Contents`, recomputes the document digest, parses CMS, and verifies the RSA signature over the full DER signed attributes. `verification.py` checks signer identity against the certificate registry and enforces the signing-revision policy before vault persistence.

[RFC 8017, PKCS #1](https://www.rfc-editor.org/rfc/rfc8017.html) · [RFC 5652, CMS](https://www.rfc-editor.org/rfc/rfc5652.html) · [ISO 32000-2, digital signatures](https://pdf-issues.pdfa.org/32000-2-2020/clause12.html#H12.8)

## Design decisions

| Decision | Rationale |
| --- | --- |
| RSA-3072 with SHA-256 | The combination targets an estimated 128 bits of classical security. SHA-256 binds both the PDF byte ranges and the CMS signed attributes to the signature. [NIST SP 800-57 Part 1, tables 2–3](https://doi.org/10.6028/NIST.SP.800-57pt1r5) |
| PKCS #1 v1.5 | The standard SHA-256 `DigestInfo` encoding and fixed-width RSA signature interoperate with the chosen PDF signature format. Verification checks the full recovered block and rejects out-of-range RSA representatives. |
| Detached CMS and X.509 | CMS embeds the algorithm identifiers, signature, and public certificate. The PDF byte ranges supply the signed content, so CMS does not need to store a second copy of the document. |
| Self-signed certificates and registry | Self-signing supports the coursework without an external certification authority. FinSecure recognizes an exact registered certificate whose public key fingerprint matches a `SIGNING` key. Earlier certificate records are retained for existing signatures. |
| Key separation and encrypted storage | The dedicated `SIGNING` key is scoped separately from sharing. The private key is wrapped with AES-256-GCM under the owner's master user key and decrypted into a short-lived handle. |
| Password confirmation and ownership | Password confirmation authorizes use of the signing key for the current action. The vault checks owner access to the selected PDF version. |
| Incremental updates | Appending the signature preserves existing PDF bytes and supports signature-only revisions. Before persistence, the vault verifies that the new revision belongs to the owner and contains only the permitted signature changes. |
| Strict byte coverage | `/ByteRange` must exclude the actual `/Contents` token of the signature and cover the rest of the signed revision. The verifier checks coverage, document digest, and RSA validity separately. |
| RSA blinding | Randomizing the message representative and private exponent reduces timing exposure from Python's variable-time modular exponentiation. A public-key self-check verifies the computed signature before it is returned. |

## Library boundaries and limitations

- pyHanko reads and writes PDF structures, creates the AcroForm signature field, and compares document revisions. FinSecure calculates the byte-range digest, constructs the CMS payload, and decides whether the PDF signature passes cryptographic verification.
- `asn1crypto` encodes and parses CMS and ASN.1 certificate structures. `cryptography` generates and loads RSA key material, exposes key numbers, and issues the self-signed X.509 certificate. The PDF signature operations use `hashlib`, Python modular exponentiation, and full-block comparison.
- The private-key arithmetic is an educational implementation. Blinding mitigates timing exposure, and Python does not provide a constant-time guarantee. The embedded signing time is a signer claim without an independent trusted timestamp.

## Tests and external verification

With the locked project dependencies installed, run:

```console
uv run --no-sync python -m pytest --disable-plugin-autoload -q signatures/tests
uv run --no-sync python manage.py test key_management.tests.test_rsa_signature signatures.tests.test_managed
```

With Poppler's `pdfsig` on `PATH`, the Django suite checks the actual embedded signature with an external validator. To verify a signed PDF downloaded from the vault, run `pdfsig -nocert signed.pdf`. This checks the signature and covered bytes with certificate trust evaluation disabled. A reader can establish trust in the coursework's self-signed certificate through separate certificate configuration.
