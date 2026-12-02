"""Cryptographic checks for FinSecure's detached PDF approval signatures."""

import re
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from hmac import compare_digest
from io import BytesIO

from asn1crypto import cms, parser
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.misc import PdfError, read_non_whitespace
from pyhanko.pdf_utils.xref import read_object_header
from pyhanko.sign.diff_analysis import DEFAULT_DIFF_POLICY, DiffResult, ModificationLevel


_EOF = re.compile(rb"[\r\n]startxref[ \t\r\n]+([0-9]+)[ \t\r\n]+%%EOF[ \t\r\n]*\Z")

SIGNATURE_FORMAT_ERRORS = (
    PdfError,
    UnsupportedAlgorithm,
    ValueError,
    TypeError,
    KeyError,
    IndexError,
    AttributeError,
    OverflowError,
)


@dataclass(frozen=True)
class SignatureProof:
    certificate_der: bytes
    certificate: x509.Certificate
    claimed_time: datetime | None
    coverage: str
    intact: bool
    valid: bool

    @property
    def signing_usage_valid(self):
        try:
            usage = self.certificate.extensions.get_extension_for_class(x509.KeyUsage).value
            return usage.digital_signature or usage.content_commitment
        except x509.ExtensionNotFound:
            return True

    @property
    def certificate_time_valid(self):
        return self.claimed_time is not None and (
            self.certificate.not_valid_before_utc
            <= self.claimed_time < self.certificate.not_valid_after_utc
        )


def _contents_offsets(pdf_bytes, reference, object_offset):
    stream = BytesIO(pdf_bytes)
    stream.seek(object_offset)
    if read_object_header(stream, strict=True) != (reference.idnum, reference.generation):
        raise ValueError("Invalid signature object reference")

    read_non_whitespace(stream, seek_back=True)
    if stream.read(2) != b"<<":
        raise ValueError("Signature object must be a dictionary")

    contents_offsets = None
    while read_non_whitespace(stream, seek_back=True) != b">":
        key = generic.NameObject.read_from_stream(stream)
        read_non_whitespace(stream, seek_back=True)
        start = stream.tell()
        value = generic.read_object(stream, reference)
        if key == "/Contents":
            if contents_offsets is not None or not isinstance(
                value, (generic.ByteStringObject, generic.TextStringObject)
            ):
                raise ValueError("Invalid /Contents value")
            contents_offsets = start, stream.tell()

    return contents_offsets


def _read_byte_range(pdf_bytes, signature):
    raw_range = signature.byte_range
    if (
        not isinstance(raw_range, generic.ArrayObject)
        or len(raw_range) != 4
        or any(not isinstance(value, generic.NumberObject) for value in raw_range)
    ):
        raise ValueError("Invalid /ByteRange")

    zero, start, end, tail_length = map(int, raw_range)
    signed_end = end + tail_length
    if zero != 0 or not (0 < start < end < signed_end <= len(pdf_bytes)):
        raise ValueError("/ByteRange is outside the PDF")

    reader = signature.reader
    revision = signature.signed_revision
    xref = reader.xrefs.get_xref_container_info(revision)
    trailer = _EOF.search(pdf_bytes[max(0, signed_end - 1024):signed_end])
    if (
        trailer is None
        or int(trailer.group(1)) != xref.declared_startxref
        or not (end <= xref.start_location <= xref.end_location <= signed_end)
    ):
        raise ValueError("/ByteRange does not cover the signed PDF revision")

    reference = signature.sig_field.get_value_as_reference("/V")
    object_offset = reader.xrefs.get_historical_ref(reference, revision)
    if not isinstance(object_offset, int) or not (0 < object_offset < start):
        raise ValueError("Cannot locate signature object in the signed revision")

    gap = pdf_bytes[start:end]
    if not (
        gap.startswith(b"<")
        and gap.endswith(b">")
        and _contents_offsets(pdf_bytes, reference, object_offset) == (start, end)
        and bytes.fromhex(gap[1:-1].decode("ascii")) == signature.pkcs7_content
    ):
        raise ValueError("/ByteRange must exclude only this signature's /Contents")

    latest_revision = revision == reader.total_revisions - 1
    if latest_revision and signed_end != len(pdf_bytes):
        raise ValueError("Unexpected bytes after the latest signed revision")
    if not latest_revision:
        next_xref = reader.xrefs.get_xref_container_info(revision + 1)
        if signed_end >= next_xref.start_location:
            raise ValueError("Signature range overlaps the next revision")

    digest = sha256()
    digest.update(memoryview(pdf_bytes)[:start])
    digest.update(memoryview(pdf_bytes)[end:signed_end])
    return digest.digest(), "ENTIRE_FILE" if latest_revision else "ENTIRE_REVISION"


def _attribute(signed_attrs, attribute, *, required=True):
    matches = [
        entry["values"] for entry in signed_attrs
        if entry["type"].native == attribute
    ]
    if not matches and not required:
        return None
    if len(matches) != 1 or len(matches[0]) != 1:
        raise ValueError(f"Expected one {attribute} CMS attribute")
    return matches[0][0].native


def _read_cms(contents):
    cms_end = parser.peek(contents)
    if any(memoryview(contents)[cms_end:]):
        raise ValueError("/Contents has nonzero bytes after the CMS payload")

    message = cms.ContentInfo.load(contents[:cms_end], strict=True)
    if message["content_type"].native != "signed_data":
        raise ValueError("Expected CMS SignedData")

    data = message["content"]
    encap = data["encap_content_info"]
    signers = data["signer_infos"]
    algorithms = [item["algorithm"].native for item in data["digest_algorithms"]]
    if (
        encap["content_type"].native != "data"
        or encap["content"].native is not None
        or len(signers) != 1
        or algorithms != ["sha256"]
    ):
        raise ValueError("Unsupported detached CMS profile")

    signer = signers[0]
    signature_algorithm = signer["signature_algorithm"]["algorithm"].native
    if (
        signer["digest_algorithm"]["algorithm"].native != "sha256"
        or signature_algorithm not in {"sha256_rsa", "rsassa_pkcs1v15"}
        or signer["sid"].name != "issuer_and_serial_number"
    ):
        raise ValueError("Unsupported CMS signer or signature algorithm")

    sid = signer["sid"].chosen
    certificates = [
        item.chosen
        for item in data["certificates"]
        if item.name == "certificate"
        and item.chosen.serial_number == sid["serial_number"].native
        and item.chosen.issuer == sid["issuer"]
    ]
    if len(certificates) != 1:
        raise ValueError("CMS signer certificate is missing or ambiguous")

    attributes = signer["signed_attrs"]
    if _attribute(attributes, "content_type") != "data":
        raise ValueError("Invalid CMS content type")

    message_digest = _attribute(attributes, "message_digest")
    if not isinstance(message_digest, bytes) or len(message_digest) != 32:
        raise ValueError("Invalid CMS SHA-256 digest")

    untagged = attributes.untag()
    der_attributes = untagged.dump()
    if der_attributes != untagged.dump(force=True):
        raise ValueError("CMS signed attributes must be DER encoded")

    return (
        certificates[0].dump(),
        message_digest,
        der_attributes,
        signer["signature"].native,
        _attribute(attributes, "signing_time", required=False),
    )


def verify_signature(pdf_bytes, signature):
    """Verify the document digest and RSA signature independently of trust."""
    if signature.sig_object.get("/SubFilter") != "/adbe.pkcs7.detached":
        raise ValueError("Unsupported PDF signature subfilter")

    document_digest, coverage = _read_byte_range(pdf_bytes, signature)
    certificate_der, message_digest, attributes, signature_bytes, claimed_time = _read_cms(
        signature.pkcs7_content
    )
    if claimed_time is None and "/M" in signature.sig_object:
        claimed_time = generic.parse_pdf_date(signature.sig_object["/M"], strict=True)

    certificate = x509.load_der_x509_certificate(certificate_der)
    public_key = certificate.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Only RSA signatures are supported")

    try:
        public_key.verify(signature_bytes, attributes, padding.PKCS1v15(), hashes.SHA256())
        valid = True
    except InvalidSignature:
        valid = False

    return SignatureProof(
        certificate_der=certificate_der,
        certificate=certificate,
        claimed_time=claimed_time,
        coverage=coverage,
        intact=compare_digest(document_digest, message_digest),
        valid=valid,
    )


def revision_modification_level(signature, proof, later_fields, *, policy=DEFAULT_DIFF_POLICY):
    """Apply the existing PDF structure policy after cryptographic verification."""
    if proof.coverage == "ENTIRE_FILE":
        return ModificationLevel.NONE
    if not later_fields:
        return ModificationLevel.OTHER

    permissions = signature.docmdp_level
    diff = policy.review_file(
        signature.reader,
        signature.signed_revision,
        field_mdp_spec=signature.fieldmdp,
        doc_mdp=permissions,
    )
    if (
        not isinstance(diff, DiffResult)
        or diff.modification_level > ModificationLevel.FORM_FILLING
        or diff.changed_form_fields - later_fields
        or (permissions is not None and diff.modification_level.value > permissions.value)
    ):
        return ModificationLevel.OTHER
    return diff.modification_level

