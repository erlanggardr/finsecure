from datetime import datetime, timedelta, timezone
from io import BytesIO
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from reportlab.pdfgen import canvas

from key_management.rsa_signature import sign_pkcs1v15_sha256
from signatures.certificates import make_certificate
from signatures.pdf_signer import sign_pdf

# Database-backed tests run through Django’s test runner.
collect_ignore = ["test_managed.py"]

ORIGINAL = b"ORIGINAL"   # panjang sama dengan FORGERY! supaya offset tetap valid
FORGERY = b"FORGERY!"


class FakeHandle:
    """Meniru handle milik key_management, hanya untuk test."""

    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def to_pkcs8_der(self):
        return self.key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def verify_certificate_binding(self, cert):
        if self.key.public_key().public_numbers() != cert.public_key().public_numbers():
            raise ValueError("certificate does not match key")

    def sign_pkcs1v15_sha256(self, data):
        return sign_pkcs1v15_sha256(self.key, data)

def build_cert(key, *, not_before, not_after, cn="Raditya Zhafran"):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before).not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )


@pytest.fixture(scope="session")
def key_and_cert():
    handle = FakeHandle()
    return handle, make_certificate(handle, "Raditya Zhafran")


@pytest.fixture(scope="session")
def other_key_and_cert():
    handle = FakeHandle()
    return handle, make_certificate(handle, "Other Person")


@pytest.fixture(scope="session")
def expired_key_and_cert():
    handle = FakeHandle()
    now = datetime.now(timezone.utc)
    cert = build_cert(handle.key,
                      not_before=now - timedelta(days=60),
                      not_after=now - timedelta(days=30))
    return handle, cert


@pytest.fixture(scope="session")
def plain_pdf():
    buf = BytesIO()
    c = canvas.Canvas(buf, pageCompression=0)
    c.drawString(100, 750, ORIGINAL.decode())
    c.save()
    return buf.getvalue()


@pytest.fixture
def options():
    return SimpleNamespace(reason="unit test")


@pytest.fixture(scope="session")
def signed_result(plain_pdf, key_and_cert):
    handle, cert = key_and_cert
    return sign_pdf(plain_pdf, handle, cert, SimpleNamespace(reason="unit test"))


@pytest.fixture(scope="session")
def signed_pdf(signed_result):
    return signed_result["bytes"]


@pytest.fixture(scope="session")
def tampered_pdf(signed_pdf):
    assert ORIGINAL in signed_pdf, "fixture PDF must contain plain text to tamper"
    return signed_pdf.replace(ORIGINAL, FORGERY, 1)
