from datetime import datetime, timedelta, timezone
from io import BytesIO

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from reportlab.pdfgen import canvas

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
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FinSecure Coursework"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Surabaya"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "East Java"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Information Security"),
    ])
    now = datetime.now(timezone.utc)
    key = serialization.load_der_private_key(handle.to_pkcs8_der(), password=None)
    public_key = key.public_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public_key)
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
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert

def build_signed_pdf_result(signed, field_name, certificate):
    return {
        "bytes": signed, 
        "field_name": field_name,
        "subject": certificate.subject.rfc4514_string(), 
        "size": len(signed),
        "certificate_fingerprint":certificate.fingerprint(hashes.SHA256()).hex(),
    }
