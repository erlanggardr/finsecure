"""RSASSA-PKCS1-v1_5 with SHA-256 for FinSecure's PDF signatures."""

from hashlib import sha256
from hmac import compare_digest
from math import gcd, lcm
from secrets import randbelow, randbits

from cryptography.hazmat.primitives.asymmetric import rsa

from .errors import IntegrityFailedError


# RFC 8017 section 9.2: DER DigestInfo prefix for SHA-256, including the NULL
# parameters and the header of the 32-byte digest OCTET STRING.
_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _encode_sha256(data: bytes, encoded_length: int) -> bytes:
    digest_info = _SHA256_DIGEST_INFO_PREFIX + sha256(data).digest()
    padding_length = encoded_length - len(digest_info) - 3
    if padding_length < 8:
        raise ValueError("RSA modulus is too small for a SHA-256 signature")
    return b"\x00\x01" + b"\xff" * padding_length + b"\x00" + digest_info


def sign_pkcs1v15_sha256(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    """Encode the message and apply RSASP1 with message and exponent blinding."""
    private = private_key.private_numbers()
    public = private.public_numbers
    modulus = public.n
    width = (modulus.bit_length() + 7) // 8
    message = int.from_bytes(_encode_sha256(data, width), "big")

    factor = randbelow(modulus - 2) + 2
    while gcd(factor, modulus) != 1:
        factor = randbelow(modulus - 2) + 2

    blinded_message = message * pow(factor, public.e, modulus) % modulus
    # Adding a multiple of the RSA exponent period preserves the signature.
    exponent_period = lcm(private.p - 1, private.q - 1)
    blinded_exponent = private.d + (randbits(128) + 1) * exponent_period
    blinded_signature = pow(blinded_message, blinded_exponent, modulus)
    signature = blinded_signature * pow(factor, -1, modulus) % modulus

    if pow(signature, public.e, modulus) != message:
        raise IntegrityFailedError("RSA signing failed its public-key self-check")
    return signature.to_bytes(width, "big")


def verify_pkcs1v15_sha256(public_key: rsa.RSAPublicKey, data: bytes, signature: bytes) -> bool:
    """Apply RSAVP1 and compare the full encoded message from RFC 8017 section 8.2.2."""
    public = public_key.public_numbers()
    width = (public.n.bit_length() + 7) // 8
    if len(signature) != width:
        return False

    representative = int.from_bytes(signature, "big")
    if representative >= public.n:
        return False

    recovered = pow(representative, public.e, public.n).to_bytes(width, "big")
    return compare_digest(recovered, _encode_sha256(data, width))
