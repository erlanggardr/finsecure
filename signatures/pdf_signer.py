from datetime import datetime, timedelta, timezone
from io import BytesIO
from types import SimpleNamespace
from reportlab.pdfgen import canvas
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from reportlab.pdfgen import canvas

from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec
from pyhanko.keys import load_cert_from_pemder  # noqa
from pyhanko_certvalidator import ValidationContext
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from asn1crypto import x509 as asn1_x509, keys as asn1_keys
from pyhanko_certvalidator.registry import SimpleCertificateStore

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

def make_in_memory_signer(private_key_handle, certificate):
    return signers.SimpleSigner(
        signing_cert = asn1_x509.Certificate.load(certificate.public_bytes(serialization.Encoding.DER)),
        signing_key = asn1_keys.PrivateKeyInfo.load(
            private_key_handle.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())),
        cert_registry=SimpleCertificateStore(),
    )

def build_signed_pdf_result(signed, field_name, certificate):
    return {"bytes": signed, "field_name": field_name,
            "subject": certificate.subject.rfc4514_string(), "size": len(signed)}

def sign_pdf(pdf_bytes, private_key_handle, certificate, options):
    # validate file, owner/signing scope and key certificate match first
    writer = IncrementalPdfFileWriter(BytesIO(pdf_bytes))
    signer = make_in_memory_signer(private_key_handle, certificate)
    field_name = f"Sig_{uuid.uuid4().hex[:8]}"
    meta = signers.PdfSignatureMetadata(
        field_name=field_name, md_algorithm="sha256",
        reason=options.reason)
    output = BytesIO()
    engine = signers.PdfSigner(
        meta, signer=signer,
        new_field_spec=SigFieldSpec(sig_field_name=field_name))
    engine.sign_pdf(writer, output=output)
    signed = output.getvalue()
    # check usable output/perform verification according to policy
    return build_signed_pdf_result(signed, field_name, certificate)