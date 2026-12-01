"""Tests C1-C4: AES-256-GCM AEAD encryption, AAD tampering, invalid inputs, and key/nonce uniqueness."""

import base64
import json
from unittest import TestCase

from key_management.services import (
    AEAD_ALGORITHM,
    AEAD_VERSION,
    AeadBlob,
    IntegrityFailedError,
    InvalidInputError,
    build_shared_document_aad,
    decrypt_aead,
    encrypt_aead,
    generate_share_key,
)


class AeadPrimitiveTests(TestCase):
    def test_c1_roundtrip_empty_json_pdf_image_and_distinct_nonces(self):
        key = generate_share_key()
        self.assertEqual(len(key), 32)
        aad = build_shared_document_aad("grant-1", "ver-1", "item-1", "bob-1")

        samples = {
            "empty": b"",
            "json": json.dumps({"full_name": "Alice", "income": 15000000}).encode("utf-8"),
            "pdf": b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n",
            "image": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(range(128)),
        }

        for name, plaintext in samples.items():
            with self.subTest(sample=name):
                b1 = encrypt_aead(key, plaintext, aad)
                b2 = encrypt_aead(key, plaintext, aad)
                self.assertEqual(b1.version, AEAD_VERSION)
                self.assertEqual(b1.algorithm, AEAD_ALGORITHM)
                self.assertEqual(len(b1.nonce), 12)
                self.assertNotEqual(b1.nonce, b2.nonce)
                self.assertNotEqual(b1.ciphertext_and_tag, b2.ciphertext_and_tag)

                self.assertEqual(decrypt_aead(key, b1, aad), plaintext)
                self.assertEqual(decrypt_aead(key, b2, aad), plaintext)

                serialized = b1.to_json()
                reloaded = AeadBlob.from_json(serialized)
                self.assertEqual(decrypt_aead(key, reloaded, aad), plaintext)

    def test_c2_tamper_ciphertext_tag_nonce_and_aad_rejected(self):
        key = generate_share_key()
        plaintext = b"Sensitive loan proof PDF bytes"
        aad = build_shared_document_aad("grant-2", "ver-9", "item-7", "bob-2")
        blob = encrypt_aead(key, plaintext, aad)

        # Tamper every byte of ciphertext + tag
        for idx in range(len(blob.ciphertext_and_tag)):
            mutated = bytearray(blob.ciphertext_and_tag)
            mutated[idx] ^= 0x01
            bad_blob = AeadBlob(blob.version, blob.algorithm, blob.nonce, bytes(mutated))
            with self.assertRaises(IntegrityFailedError):
                decrypt_aead(key, bad_blob, aad)

        # Tamper nonce
        for idx in range(len(blob.nonce)):
            mutated_nonce = bytearray(blob.nonce)
            mutated_nonce[idx] ^= 0x80
            bad_blob = AeadBlob(blob.version, blob.algorithm, bytes(mutated_nonce), blob.ciphertext_and_tag)
            with self.assertRaises(IntegrityFailedError):
                decrypt_aead(key, bad_blob, aad)

        # Tamper AAD
        wrong_aad = build_shared_document_aad("grant-2", "ver-9", "item-7", "eve-9")
        with self.assertRaises(IntegrityFailedError):
            decrypt_aead(key, blob, wrong_aad)

    def test_c3_wrong_key_and_malformed_blobs_rejected(self):
        key = generate_share_key()
        wrong_key = generate_share_key()
        aad = b"ctx"
        blob = encrypt_aead(key, b"hello", aad)

        with self.assertRaises(IntegrityFailedError):
            decrypt_aead(wrong_key, blob, aad)

        for bad_key in (b"", b"short", b"x" * 16, b"x" * 31, b"x" * 33, "not-bytes"):
            with self.assertRaises(InvalidInputError):
                encrypt_aead(bad_key, b"hello", aad)  # type: ignore[arg-type]
            with self.assertRaises(InvalidInputError):
                decrypt_aead(bad_key, blob, aad)  # type: ignore[arg-type]

        bad_blobs = [
            AeadBlob(2, AEAD_ALGORITHM, blob.nonce, blob.ciphertext_and_tag),
            AeadBlob(True, AEAD_ALGORITHM, blob.nonce, blob.ciphertext_and_tag),  # type: ignore[arg-type]
            AeadBlob(AEAD_VERSION, "AES-256-CBC", blob.nonce, blob.ciphertext_and_tag),
            AeadBlob(AEAD_VERSION, "RC4", blob.nonce, blob.ciphertext_and_tag),
            AeadBlob(AEAD_VERSION, AEAD_ALGORITHM, b"short", blob.ciphertext_and_tag),
            AeadBlob(AEAD_VERSION, AEAD_ALGORITHM, b"n" * 16, blob.ciphertext_and_tag),
            AeadBlob(AEAD_VERSION, AEAD_ALGORITHM, blob.nonce, b"short-tag"),
        ]
        for bad_blob in bad_blobs:
            with self.assertRaises(InvalidInputError):
                decrypt_aead(key, bad_blob, aad)

        # Non-canonical base64 (non-zero unused padding bits in last char)
        raw_dict = blob.to_dict()
        # 12-byte nonce has 16 base64 chars with no '=' padding, so check ciphertext_and_tag or malformed padding
        raw_dict["nonce"] = base64.b64encode(blob.nonce).decode("ascii") + "\n"
        with self.assertRaises(InvalidInputError):
            AeadBlob.from_dict(raw_dict)

        raw_dict_extra = blob.to_dict()
        raw_dict_extra["extra"] = "unexpected"
        with self.assertRaises(InvalidInputError):
            AeadBlob.from_dict(raw_dict_extra)

    def test_c4_distinct_nonces_within_grant_and_distinct_ssks_across_grants(self):
        doc1 = b"%PDF-1.4 doc 1"
        doc2 = b"%PDF-1.4 doc 2"

        ssk_grant1 = generate_share_key()
        ssk_grant2 = generate_share_key()
        self.assertNotEqual(ssk_grant1, ssk_grant2)

        aad_g1_d1 = build_shared_document_aad("g1", "v1", "i1", "bob")
        aad_g1_d2 = build_shared_document_aad("g1", "v2", "i2", "bob")
        aad_g2_d1 = build_shared_document_aad("g2", "v1", "i3", "bob")

        b_g1_d1 = encrypt_aead(ssk_grant1, doc1, aad_g1_d1)
        b_g1_d2 = encrypt_aead(ssk_grant1, doc2, aad_g1_d2)
        b_g2_d1 = encrypt_aead(ssk_grant2, doc1, aad_g2_d1)

        self.assertNotEqual(b_g1_d1.nonce, b_g1_d2.nonce)
        self.assertNotEqual(b_g1_d1.ciphertext_and_tag, b_g2_d1.ciphertext_and_tag)
        self.assertEqual(decrypt_aead(ssk_grant1, b_g1_d1, aad_g1_d1), doc1)
        self.assertEqual(decrypt_aead(ssk_grant1, b_g1_d2, aad_g1_d2), doc2)
        self.assertEqual(decrypt_aead(ssk_grant2, b_g2_d1, aad_g2_d1), doc1)
