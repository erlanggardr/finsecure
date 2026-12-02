from io import BytesIO

from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.diff_analysis import ModificationLevel

from .pdf_signature_validation import (
    SIGNATURE_FORMAT_ERRORS,
    revision_modification_level,
    verify_signature,
)

def verify(pdf_bytes, cert):
    reader = PdfFileReader(BytesIO(pdf_bytes))
    if reader.encrypted:
        return {"signed": False, "bottom_line": False, "signatures": []}

    certificate_der = cert.public_bytes(serialization.Encoding.DER)
    signatures = reader.embedded_signatures
    results = []
    for index, signature in enumerate(signatures):
        try:
            proof = verify_signature(pdf_bytes, signature)
            later_fields = {later.field_name for later in signatures[index + 1:]}
            level = revision_modification_level(signature, proof, later_fields)
        except SIGNATURE_FORMAT_ERRORS:
            results.append({
                "field_name": signature.field_name,
                "intact": False,
                "valid": False,
                "trusted": False,
                "modification_level": str(ModificationLevel.OTHER),
                "bottom_line": False,
            })
            continue

        trusted = (
            proof.certificate_der == certificate_der
            and proof.signing_usage_valid
            and proof.certificate_time_valid
        )
        results.append({
            "field_name": signature.field_name,
            "intact": proof.intact,
            "valid": proof.valid,
            "trusted": trusted,
            "modification_level": str(level),
            "bottom_line": (
                proof.intact and proof.valid and trusted
                and level != ModificationLevel.OTHER
            ),
        })

    return {
        "signed": bool(results),
        "bottom_line": bool(results) and all(result["bottom_line"] for result in results),
        "signatures": results,
    }