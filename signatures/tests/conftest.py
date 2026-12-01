from io import BytesIO
from types import SimpleNamespace

import pytest
from reportlab.pdfgen import canvas

from certificates import make_certificate
from pdf_signer import sign_pdf


ORIGINAL = b"ORIGINAL"   # same length as FORGERY! so offsets stay valid
FORGERY = b"FORGERY!"


@pytest.fixture(scope="session")
def key_and_cert():
    return make_certificate()           # generated test key only


@pytest.fixture(scope="session")
def other_key_and_cert():
    return make_certificate()           # a different, untrusted identity


@pytest.fixture(scope="session")
def plain_pdf():
    buf = BytesIO()
    c = canvas.Canvas(buf, pageCompression=0)   # uncompressed, so text is findable
    c.drawString(100, 750, ORIGINAL.decode())
    c.save()
    return buf.getvalue()


@pytest.fixture
def options():
    return SimpleNamespace(reason="unit test")


@pytest.fixture(scope="session")
def signed_result(plain_pdf, key_and_cert):
    key, cert = key_and_cert
    return sign_pdf(plain_pdf, key, cert, SimpleNamespace(reason="unit test"))


@pytest.fixture(scope="session")
def signed_pdf(signed_result):
    return signed_result["bytes"]


@pytest.fixture(scope="session")
def tampered_pdf(signed_pdf):
    assert ORIGINAL in signed_pdf, "fixture PDF must contain plain text to tamper"
    return signed_pdf.replace(ORIGINAL, FORGERY, 1)