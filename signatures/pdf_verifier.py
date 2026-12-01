from io import BytesIO

from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from asn1crypto import x509 as asn1_x509


def verify(pdf_bytes, cert):
    reader = PdfFileReader(BytesIO(pdf_bytes))
    root = asn1_x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))
    vc = ValidationContext(trust_roots=[root])
    results = []
    for sig in reader.embedded_signatures:
        st = validate_pdf_signature(sig, signer_validation_context=vc)
        results.append({
            "field_name": sig.field_name,
            "intact": st.intact,
            "valid": st.valid,
            "trusted": st.trusted,
            "modification_level": str(st.modification_level),
            "bottom_line": st.bottom_line,
        })
    return {"signed": bool(results), "bottom_line": bool(results) and all(r["bottom_line"] for r in results), "signatures": results}
