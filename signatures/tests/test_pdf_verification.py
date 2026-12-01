from signatures.pdf_verifier import verify


def test_valid_signature_is_trusted(signed_pdf, key_and_cert):
    _, cert = key_and_cert
    result = verify(signed_pdf, cert)
    assert result["signed"] is True
    assert result["bottom_line"] is True
    sig = result["signatures"][0]
    assert sig["intact"] and sig["valid"] and sig["trusted"]


def test_field_name_reported(signed_result, key_and_cert):
    _, cert = key_and_cert
    result = verify(signed_result["bytes"], cert)
    assert result["signatures"][0]["field_name"] == signed_result["field_name"]


def test_unsigned_pdf_reports_no_signature(plain_pdf, key_and_cert):
    _, cert = key_and_cert
    result = verify(plain_pdf, cert)
    assert result["signed"] is False
    assert result["bottom_line"] is False


def test_tampered_pdf_fails(tampered_pdf, key_and_cert):
    _, cert = key_and_cert
    result = verify(tampered_pdf, cert)
    assert result["bottom_line"] is False
    sig = result["signatures"][0]
    assert sig["intact"] is False or sig["valid"] is False


def test_untrusted_signer_fails(signed_pdf, other_key_and_cert):
    # signature is mathematically fine, but we trust a different certificate
    _, other_cert = other_key_and_cert
    result = verify(signed_pdf, other_cert)
    sig = result["signatures"][0]
    assert sig["intact"] is True
    assert sig["trusted"] is False
    assert result["bottom_line"] is False


def test_truncated_file_does_not_pass(signed_pdf, key_and_cert):
    _, cert = key_and_cert
    try:
        result = verify(signed_pdf[: len(signed_pdf) // 2], cert)
    except Exception:
        return          # raising on a corrupt file is acceptable
    assert result["bottom_line"] is False