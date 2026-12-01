from io import BytesIO

import pytest
from cryptography.hazmat.primitives import hashes
from pyhanko.pdf_utils.reader import PdfFileReader

from key_management.errors import ExpiredError
from signatures.pdf_signer import sign_pdf


def test_result_has_expected_keys(signed_result):
    assert set(signed_result) == {
        "bytes", "field_name", "subject", "size", "certificate_fingerprint",
    }


def test_fingerprint_matches_certificate(signed_result, key_and_cert):
    _, cert = key_and_cert
    assert signed_result["certificate_fingerprint"] == cert.fingerprint(hashes.SHA256()).hex()


def test_output_is_a_pdf(signed_pdf):
    assert signed_pdf.startswith(b"%PDF-")
    assert b"%%EOF" in signed_pdf[-1024:]


def test_size_matches_bytes(signed_result):
    assert signed_result["size"] == len(signed_result["bytes"])


def test_signed_pdf_is_larger_than_original(plain_pdf, signed_pdf):
    assert len(signed_pdf) > len(plain_pdf)


def test_original_bytes_preserved(plain_pdf, signed_pdf):
    assert signed_pdf.startswith(plain_pdf)


def test_signature_structure_present(signed_pdf):
    assert b"/ByteRange" in signed_pdf
    assert b"/Contents" in signed_pdf
    assert b"/adbe.pkcs7.detached" in signed_pdf


def test_field_name_format(signed_result):
    assert signed_result["field_name"].startswith("Sig_")
    assert len(signed_result["field_name"]) == len("Sig_") + 8


def test_embedded_signature_found_with_same_field_name(signed_result):
    reader = PdfFileReader(BytesIO(signed_result["bytes"]))
    sigs = reader.embedded_signatures
    assert len(sigs) == 1
    assert sigs[0].field_name == signed_result["field_name"]


def test_reason_is_embedded(signed_pdf):
    reader = PdfFileReader(BytesIO(signed_pdf))
    sig_obj = reader.embedded_signatures[0].sig_object
    assert str(sig_obj["/Reason"]) == "unit test"


def test_subject_in_result(signed_result, key_and_cert):
    _, cert = key_and_cert
    assert signed_result["subject"] == cert.subject.rfc4514_string()


def test_field_names_differ_between_signings(plain_pdf, key_and_cert, options):
    handle, cert = key_and_cert
    a = sign_pdf(plain_pdf, handle, cert, options)
    b = sign_pdf(plain_pdf, handle, cert, options)
    assert a["field_name"] != b["field_name"]


def test_mismatched_key_and_certificate_is_rejected(
    plain_pdf, key_and_cert, other_key_and_cert, options
):
    _, cert = key_and_cert
    other_handle, _ = other_key_and_cert
    with pytest.raises(ValueError):          # sesuaikan dengan error asli milik temanmu
        sign_pdf(plain_pdf, other_handle, cert, options)


def test_expired_certificate_is_rejected(plain_pdf, expired_key_and_cert, options):
    handle, cert = expired_key_and_cert
    with pytest.raises(ExpiredError):
        sign_pdf(plain_pdf, handle, cert, options)


def test_invalid_pdf_input_raises(key_and_cert, options):
    handle, cert = key_and_cert
    with pytest.raises(Exception):
        sign_pdf(b"this is not a pdf", handle, cert, options)