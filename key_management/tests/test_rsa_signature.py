from unittest import TestCase

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from key_management.rsa_signature import sign_pkcs1v15_sha256, verify_pkcs1v15_sha256


class Pkcs1SignatureTests(TestCase):
    data = b"Synthetic CMS signed attributes"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.public_key = cls.key.public_key()
        cls.signature = cls.key.sign(cls.data, padding.PKCS1v15(), hashes.SHA256())

    def test_signer_and_verifier_match_library_reference(self):
        for data in (b"", self.data):
            with self.subTest(data=data):
                expected = self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())
                self.assertEqual(sign_pkcs1v15_sha256(self.key, data), expected)
                self.assertTrue(verify_pkcs1v15_sha256(self.public_key, data, expected))
        self.assertEqual(len(self.signature), 384)

    def test_rejects_wrong_message_signature_and_public_key(self):
        changed_signature = self.signature[:-1] + bytes([self.signature[-1] ^ 1])
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key()
        self.assertFalse(verify_pkcs1v15_sha256(self.public_key, self.data + b"!", self.signature))
        self.assertFalse(verify_pkcs1v15_sha256(self.public_key, self.data, changed_signature))
        self.assertFalse(verify_pkcs1v15_sha256(other_key, self.data, self.signature))

    def test_rejects_noncanonical_signature_representatives(self):
        modulus = self.public_key.public_numbers().n
        width = len(self.signature)
        for signature in (
            self.signature[1:],
            b"\x00" + self.signature,
            modulus.to_bytes(width, "big"),
            (modulus + 1).to_bytes(width, "big"),
        ):
            with self.subTest(length=len(signature), value=int.from_bytes(signature, "big")):
                self.assertFalse(verify_pkcs1v15_sha256(self.public_key, self.data, signature))

    def test_rejects_incorrect_pkcs1_padding_even_with_correct_digest(self):
        private = self.key.private_numbers()
        public = private.public_numbers
        width = len(self.signature)
        valid_block = pow(int.from_bytes(self.signature, "big"), public.e, public.n).to_bytes(width, "big")
        bad_block = valid_block[:2] + b"\xfe" + valid_block[3:]
        signature = pow(int.from_bytes(bad_block, "big"), private.d, public.n).to_bytes(width, "big")

        self.assertFalse(verify_pkcs1v15_sha256(self.public_key, self.data, signature))
