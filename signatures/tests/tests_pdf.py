from datetime import datetime, timedelta, timezone
from io import BytesIO
from types import SimpleNamespace
from reportlab.pdfgen import canvas

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from reportlab.pdfgen import canvas

def make_pdf():
    b = BytesIO()
    c = canvas.Canvas(b)
    c.drawString(100, 750, "TEST")
    c.save()
    return b.getvalue()

def make_certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Raditya Zhafran")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert

if __name__  == "__main__":
    pdf = make_pdf()
    print(pdf)
    key, cert = make_certificate()
    # print(key)
    # print(cert)