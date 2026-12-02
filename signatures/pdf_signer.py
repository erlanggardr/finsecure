from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.misc import PdfWriteError
from pyhanko.sign.fields import (
    SigFieldSpec,
    append_signature_field,
    ensure_sig_flags,
    enumerate_sig_fields,
)

from key_management.errors import ExpiredError

from .certificates import build_signed_pdf_result
from .cms_signature import build_detached_cms

_CMS_CAPACITY = 16384
_NUMBER_WIDTH = 20

class _Placeholder(generic.PdfObject):
    def __init__(self, template):
        self.template = template
        self.offset = None

    def write_to_stream(self, stream, handler=None, container_ref=None):
        self.offset = stream.tell()
        stream.write(self.template)

    def fill(self, data, value):
        if self.offset is None or len(value) != len(self.template):
            raise PdfWriteError("Invalid signature placeholder")
        end = self.offset + len(self.template)
        if data[self.offset:end] != self.template:
            raise PdfWriteError("Signature placeholder changed unexpectedly")
        data[self.offset:end] = value


def _format_ranges(values):
    integers = (f"{value:0{_NUMBER_WIDTH}d}".encode("ascii") for value in values)
    return b"[" + b" ".join(integers) + b"]"


def sign_pdf(pdf_bytes, private_key_handle, certificate, options):
    private_key_handle.verify_certificate_binding(certificate)
    now = datetime.now(timezone.utc)
    if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
        raise ExpiredError("Signing certificate is outside its validity period")

    writer = IncrementalPdfFileWriter(BytesIO(pdf_bytes))
    if writer.prev.encrypted:
        raise PdfWriteError("Encrypted PDFs are unsupported for signing")

    field_name = f"Sig_{uuid4().hex[:8]}"
    append_signature_field(writer, SigFieldSpec(sig_field_name=field_name))
    ensure_sig_flags(writer, lock_sig_flags=True)
    _, _, field_ref = next(enumerate_sig_fields(writer, with_name=field_name))

    byte_range = _Placeholder(_format_ranges((0, 0, 0, 0)))
    contents = _Placeholder(b"<" + b"0" * (2 * _CMS_CAPACITY) + b">")
    name = generic.pdf_name
    signature = generic.DictionaryObject({
        name("/Type"): name("/Sig"),
        name("/Filter"): name("/Adobe.PPKLite"),
        name("/SubFilter"): name("/adbe.pkcs7.detached"),
        name("/ByteRange"): byte_range,
        name("/Contents"): contents,
        name("/M"): generic.pdf_date(now),
    })
    if options.reason:
        signature[name("/Reason")] = generic.TextStringObject(options.reason)

    field_ref.get_object()[name("/V")] = writer.add_object(signature)
    writer.mark_update(field_ref)

    output = BytesIO()
    writer.write(output)
    data = bytearray(output.getvalue())

    start = contents.offset
    if start is None:
        raise PdfWriteError("Missing /Contents placeholder")
    end = start + len(contents.template)
    byte_range.fill(data, _format_ranges((0, start, end, len(data) - end)))

    digest = sha256()
    digest.update(memoryview(data)[:start])
    digest.update(memoryview(data)[end:])
    cms_der = build_detached_cms(
        digest.digest(),
        certificate.public_bytes(serialization.Encoding.DER),
        private_key_handle.sign_pkcs1v15_sha256,
    )

    if len(cms_der) > _CMS_CAPACITY:
        raise PdfWriteError("CMS signature does not fit in /Contents")

    padded_hex = cms_der.hex().encode("ascii").ljust(2 * _CMS_CAPACITY, b"0")
    contents.fill(data, b"<" + padded_hex + b">")
    return build_signed_pdf_result(bytes(data), field_name, certificate)