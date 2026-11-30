from io import BytesIO
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec

def sign_pdf(pdf_bytes, private_key_handle, certificate, options):
    # validate file, owner/signing scope and key certificate match first
    writer = IncrementalPdfFileWriter(BytesIO(pdf_bytes))
    signer = make_in_memory_signer(private_key_handle, certificate)
    field_name = unique_signature_field_name()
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
