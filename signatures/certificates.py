from datetime import datetime, timedelta, timezone
from io import BytesIO
from types import SimpleNamespace
from reportlab.pdfgen import canvas
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pyhanko.sign import signers
from pyhanko.keys import load_cert_from_pemder  # noqa
from pyhanko_certvalidator import ValidationContext
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from asn1crypto import x509 as asn1_x509, keys as asn1_keys
from pyhanko_certvalidator.registry import SimpleCertificateStore

from key_management.errors import ExpiredError

def make_pdf():
    b = BytesIO()
    c = canvas.Canvas(b)
    c.drawString(100, 750, "TEST")
    c.save()
    return b.getvalue()

def make_certificate(handle, common_name):
    common_name = common_name.strip()
    if not common_name:
        raise ValueError("Common name is required")

    common_name = common_name.encode("utf-8")[:64].decode("utf-8", errors="ignore")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    key = serialization.load_der_private_key(handle.to_pkcs8_der(), password=None)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=True,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False),
        critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert

def make_in_memory_signer(handle, certificate):
    handle.verify_certificate_binding(certificate)
    now = datetime.now(timezone.utc)
    if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
        raise ExpiredError("Signing certificate is outside its validity period")
    return signers.SimpleSigner(
        signing_cert = asn1_x509.Certificate.load(certificate.public_bytes(serialization.Encoding.DER)),
        signing_key = asn1_keys.PrivateKeyInfo.load(handle.to_pkcs8_der()),
        cert_registry=SimpleCertificateStore(),
    )

def build_signed_pdf_result(signed, field_name, certificate):
    return {
        "bytes": signed, 
        "field_name": field_name,
        "subject": certificate.subject.rfc4514_string(), 
        "size": len(signed),
        "certificate_fingerprint":certificate.fingerprint(hashes.SHA256()).hex(),
    }
