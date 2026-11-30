from io import BytesIO
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from asn1crypto import x509 as asn1_x509

from signatures.pdf_signer import make_pdf, make_certificate, sign_pdf

if __name__  == "__main__":
    pdf = make_pdf()

    key, cert = make_certificate()
    res = sign_pdf(pdf, key, cert, SimpleNamespace(reason="Test"))
    print("Hasil:", {k: v for k, v in res.items() if k != "bytes"})
    open("signed.pdf", "wb").write(res["bytes"])

    r = PdfFileReader(BytesIO(res["bytes"]))
    sig = r.embedded_signatures[0]
    root = asn1_x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))
    vc = ValidationContext(trust_roots=[root])
    st = validate_pdf_signature(sig, vc)
    print("intact:", st.intact, "| valid:", st.valid, "| trusted:", st.trusted)

    bad = bytearray(res["bytes"])
    i = bad.find(b"TEST")
    bad[i] = ord("X")
    st2 = validate_pdf_signature(PdfFileReader(BytesIO(bytes(bad))).embedded_signatures[0], vc)
    print("tampered -> intact:", st2.intact, "| valid:", st2.valid)
