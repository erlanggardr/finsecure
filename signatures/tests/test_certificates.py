from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from key_management.errors import ExpiredError
from signatures.certificates import (
    make_certificate, make_in_memory_signer, build_signed_pdf_result,
)


def cn_of(cert):
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def test_key_is_rsa_2048_with_standard_exponent(key_and_cert):
    handle, _ = key_and_cert
    assert isinstance(handle.key, rsa.RSAPrivateKey)
    assert handle.key.key_size == 2048
    assert handle.key.public_key().public_numbers().e == 65537


def test_certificate_is_self_signed(key_and_cert):
    _, cert = key_and_cert
    assert cert.subject == cert.issuer


def test_certificate_subject_common_name(key_and_cert):
    _, cert = key_and_cert
    assert cn_of(cert) == "Raditya Zhafran"


def test_certificate_uses_the_given_key(key_and_cert):
    handle, cert = key_and_cert
    assert handle.key.public_key().public_numbers() == cert.public_key().public_numbers()


def test_certificate_uses_sha256(key_and_cert):
    _, cert = key_and_cert
    assert isinstance(cert.signature_hash_algorithm, hashes.SHA256)


def test_certificate_validity_period(key_and_cert):
    _, cert = key_and_cert
    now = datetime.now(timezone.utc)
    assert cert.not_valid_before_utc <= now + timedelta(minutes=1)
    assert now < cert.not_valid_after_utc
    assert cert.not_valid_after_utc - cert.not_valid_before_utc >= timedelta(days=30)


def test_certificate_is_not_a_ca(key_and_cert):
    _, cert = key_and_cert
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical is True
    assert bc.value.ca is False


def test_certificate_key_usage_allows_signing(key_and_cert):
    _, cert = key_and_cert
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.digital_signature is True
    assert ku.content_commitment is True
    assert ku.key_cert_sign is False


def test_each_certificate_is_unique(key_and_cert, other_key_and_cert):
    assert key_and_cert[1].serial_number != other_key_and_cert[1].serial_number
    assert key_and_cert[1].fingerprint(hashes.SHA256()) != \
        other_key_and_cert[1].fingerprint(hashes.SHA256())


def test_long_common_name_is_truncated_to_64_bytes(key_and_cert):
    handle, _ = key_and_cert
    cert = make_certificate(handle, "a" * 200)
    assert len(cn_of(cert).encode("utf-8")) <= 64


def test_name_cut_in_middle_of_multibyte_char(key_and_cert):
    # byte ke-64 memotong karakter "é"; gagal selama masih errors="ignores"
    handle, _ = key_and_cert
    cert = make_certificate(handle, "a" * 63 + "é")
    assert cn_of(cert) == "a" * 63


def test_empty_common_name_is_rejected(key_and_cert):
    handle, _ = key_and_cert
    with pytest.raises(ValueError):
        make_certificate(handle, "   ")


def test_make_in_memory_signer(key_and_cert):
    handle, cert = key_and_cert
    signer = make_in_memory_signer(handle, cert)
    assert signer.signing_cert.subject.human_friendly.endswith("Raditya Zhafran")


def test_signer_rejects_certificate_of_other_key(key_and_cert, other_key_and_cert):
    handle, _ = key_and_cert
    _, other_cert = other_key_and_cert
    with pytest.raises(ValueError):          # sesuaikan dengan error asli milik temanmu
        make_in_memory_signer(handle, other_cert)


def test_signer_rejects_expired_certificate(expired_key_and_cert):
    handle, cert = expired_key_and_cert
    with pytest.raises(ExpiredError):
        make_in_memory_signer(handle, cert)


def test_build_signed_pdf_result(key_and_cert):
    _, cert = key_and_cert
    result = build_signed_pdf_result(b"abc", "Sig_1", cert)
    assert result == {
        "bytes": b"abc",
        "field_name": "Sig_1",
        "subject": cert.subject.rfc4514_string(),
        "size": 3,
        "certificate_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
    }