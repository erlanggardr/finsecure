"""Approved cryptographic primitives (AES-256-GCM and RSA-3072 OAEP SHA-256)."""

from __future__ import annotations

import hashlib
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import IntegrityFailedError, InvalidInputError
from .types import (
    AEAD_ALGORITHM,
    AEAD_VERSION,
    AES_KEY_SIZE,
    ENVELOPE_ALGORITHM as OAEP_ALGORITHM,
    GCM_NONCE_SIZE,
    GCM_TAG_SIZE,
    MAX_AEAD_PLAINTEXT_BYTES,
    RSA_ALGORITHM_NAME,
    RSA_CIPHERTEXT_SIZE,
    RSA_KEY_BITS,
    RSA_PUBLIC_EXPONENT,
    AeadBlob,
    is_exact_int,
)

MAX_PUBLIC_PEM_BYTES = 16 * 1024


def generate_share_key() -> bytes:
    """Generate a cryptographically random 256-bit sharing key (SSK)."""
    return AESGCM.generate_key(bit_length=256)


def validate_aead_blob(blob: AeadBlob) -> None:
    if not isinstance(blob, AeadBlob):
        raise InvalidInputError("Expected AeadBlob instance")
    if not is_exact_int(blob.version) or blob.version != AEAD_VERSION:
        raise InvalidInputError("Unsupported AEAD blob version")
    if blob.algorithm != AEAD_ALGORITHM:
        raise InvalidInputError("Unsupported AEAD algorithm")
    if not isinstance(blob.nonce, bytes) or len(blob.nonce) != GCM_NONCE_SIZE:
        raise InvalidInputError("AEAD nonce must be 12 bytes")
    if not isinstance(blob.ciphertext_and_tag, bytes):
        raise InvalidInputError("AEAD ciphertext_and_tag must be bytes")
    if len(blob.ciphertext_and_tag) < GCM_TAG_SIZE:
        raise InvalidInputError("AEAD ciphertext_and_tag is shorter than 16-byte tag")
    if len(blob.ciphertext_and_tag) > MAX_AEAD_PLAINTEXT_BYTES + GCM_TAG_SIZE:
        raise InvalidInputError("AEAD ciphertext_and_tag exceeds maximum supported size")


def encrypt_aead(key: bytes, plaintext: bytes, aad: bytes) -> AeadBlob:
    """Encrypt plaintext with AES-256-GCM and a fresh 96-bit CSPRNG nonce."""
    if not isinstance(key, bytes) or len(key) != AES_KEY_SIZE:
        raise InvalidInputError("Expected 256-bit (32-byte) AES key")
    if not isinstance(plaintext, bytes):
        raise InvalidInputError("Plaintext must be bytes")
    if len(plaintext) > MAX_AEAD_PLAINTEXT_BYTES:
        raise InvalidInputError("Plaintext exceeds maximum supported size")
    if not isinstance(aad, bytes):
        raise InvalidInputError("AAD must be bytes")

    nonce = secrets.token_bytes(GCM_NONCE_SIZE)
    ciphertext_and_tag = AESGCM(key).encrypt(nonce, plaintext, aad)
    return AeadBlob(
        version=AEAD_VERSION,
        algorithm=AEAD_ALGORITHM,
        nonce=nonce,
        ciphertext_and_tag=ciphertext_and_tag,
    )


def decrypt_aead(key: bytes, blob: AeadBlob, aad: bytes) -> bytes:
    """Authenticate and decrypt an AeadBlob with AES-256-GCM."""
    validate_aead_blob(blob)
    if not isinstance(key, bytes) or len(key) != AES_KEY_SIZE:
        raise InvalidInputError("Expected 256-bit (32-byte) AES key")
    if not isinstance(aad, bytes):
        raise InvalidInputError("AAD must be bytes")
    try:
        return AESGCM(key).decrypt(blob.nonce, blob.ciphertext_and_tag, aad)
    except InvalidTag:
        raise IntegrityFailedError("Could not authenticate ciphertext") from None


def build_oaep_padding(label: bytes) -> padding.OAEP:
    if not isinstance(label, bytes):
        raise InvalidInputError("OAEP label must be bytes")
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=label,
    )


def validate_rsa_public_key(public_key: object) -> rsa.RSAPublicKey:
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise InvalidInputError("Expected an RSA public key")
    if public_key.key_size != RSA_KEY_BITS:
        raise InvalidInputError(f"Unsupported RSA key size {public_key.key_size}; required {RSA_KEY_BITS}")
    numbers = public_key.public_numbers()
    if numbers.e != RSA_PUBLIC_EXPONENT:
        raise InvalidInputError("Unsupported RSA public exponent; required 65537")
    return public_key


def validate_rsa_private_key(private_key: object) -> rsa.RSAPrivateKey:
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise InvalidInputError("Expected an RSA private key")
    if private_key.key_size != RSA_KEY_BITS:
        raise InvalidInputError(f"Unsupported RSA key size {private_key.key_size}; required {RSA_KEY_BITS}")
    validate_rsa_public_key(private_key.public_key())
    return private_key


def compute_spki_fingerprint(public_key: rsa.RSAPublicKey) -> tuple[str, str]:
    """Return canonical SubjectPublicKeyInfo PEM and lowercase SHA-256 hex digest of SPKI DER."""
    validate_rsa_public_key(public_key)
    spki_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return spki_pem, hashlib.sha256(spki_der).hexdigest()


def parse_and_validate_public_pem(public_pem: bytes | str) -> tuple[rsa.RSAPublicKey, str, str]:
    if isinstance(public_pem, str):
        pem_bytes = public_pem.encode("utf-8")
    elif isinstance(public_pem, bytes):
        pem_bytes = public_pem
    else:
        raise InvalidInputError("Public key PEM must be str or bytes")

    if not pem_bytes or len(pem_bytes) > MAX_PUBLIC_PEM_BYTES:
        raise InvalidInputError("Public key PEM is empty or exceeds size limit")

    try:
        loaded = serialization.load_pem_public_key(pem_bytes)
    except (ValueError, TypeError) as exc:
        raise InvalidInputError("Invalid public key PEM") from exc

    rsa_pub = validate_rsa_public_key(loaded)
    canonical_pem, fingerprint = compute_spki_fingerprint(rsa_pub)
    return rsa_pub, canonical_pem, fingerprint


def rsa_oaep_encrypt(public_key: rsa.RSAPublicKey, ssk: bytes, label: bytes) -> bytes:
    rsa_pub = validate_rsa_public_key(public_key)
    if not isinstance(ssk, bytes) or len(ssk) != AES_KEY_SIZE:
        raise InvalidInputError("Expected 32-byte share key for RSA-OAEP encryption")
    ciphertext = rsa_pub.encrypt(ssk, build_oaep_padding(label))
    if len(ciphertext) != RSA_CIPHERTEXT_SIZE:
        raise IntegrityFailedError("Unexpected RSA-OAEP ciphertext length")
    return ciphertext


def rsa_oaep_decrypt(private_key: rsa.RSAPrivateKey, ciphertext: bytes, label: bytes) -> bytes:
    rsa_priv = validate_rsa_private_key(private_key)
    if not isinstance(ciphertext, bytes) or len(ciphertext) != RSA_CIPHERTEXT_SIZE:
        raise InvalidInputError(f"Expected {RSA_CIPHERTEXT_SIZE}-byte RSA-3072 ciphertext")
    try:
        plaintext = rsa_priv.decrypt(ciphertext, build_oaep_padding(label))
    except ValueError:
        raise IntegrityFailedError("Envelope decryption failed") from None
    if len(plaintext) != AES_KEY_SIZE:
        raise IntegrityFailedError("Decrypted share key has invalid length")
    return plaintext


__all__ = [
    "AEAD_VERSION",
    "AEAD_ALGORITHM",
    "AES_KEY_SIZE",
    "GCM_NONCE_SIZE",
    "GCM_TAG_SIZE",
    "MAX_AEAD_PLAINTEXT_BYTES",
    "RSA_ALGORITHM_NAME",
    "RSA_KEY_BITS",
    "RSA_PUBLIC_EXPONENT",
    "RSA_CIPHERTEXT_SIZE",
    "OAEP_ALGORITHM",
    "generate_share_key",
    "validate_aead_blob",
    "encrypt_aead",
    "decrypt_aead",
    "build_oaep_padding",
    "validate_rsa_public_key",
    "validate_rsa_private_key",
    "compute_spki_fingerprint",
    "parse_and_validate_public_pem",
    "rsa_oaep_encrypt",
    "rsa_oaep_decrypt",
]
