"""Verify PDF signatures against FinSecure's certificate registry."""

from hashlib import sha256
from io import BytesIO

from asn1crypto import x509
from pyhanko.pdf_utils.generic import ArrayObject, DictionaryObject, pdf_name
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.diff_analysis import (
    DEFAULT_DIFF_POLICY,
    DiffResult,
    FormUpdatingRule,
    ModificationLevel,
    SigFieldCreationRule,
    SigFieldModificationRule,
    StandardDiffPolicy,
    SuspiciousModification,
)
from cryptography.hazmat.primitives import serialization
from .pdf_signature_validation import (
    SIGNATURE_FORMAT_ERRORS,
    revision_modification_level,
    verify_signature,
)

from key_management.errors import SignatureInvalidError
from key_management.models import UserKeyPair

from .models import SigningCertificate

VALID_RECOGNIZED = "VALID_RECOGNIZED"
VALID_UNTRUSTED = "VALID_UNTRUSTED"
INVALID = "INVALID"
UNSIGNED = "UNSIGNED"
ERROR = "ERROR"


class _FirstSignatureFormRule(FormUpdatingRule):
    def __init__(self):
        super().__init__([SigFieldCreationRule(), SigFieldModificationRule()])
        self.ignored_acroform_keys = self.ignored_acroform_keys | {"/SigFlags"}

    def apply(self, old, new):
        form = new.root.get("/AcroForm")
        if form is None or form.get_object().get("/SigFlags") != 3:
            raise SuspiciousModification("Signing revision must set the signature flags")
        root = old.root
        form_key = pdf_name("/AcroForm")
        if form_key in root:
            yield from super().apply(old, new)
            return

        # pyHanko 0.31 expects an existing AcroForm dictionary during comparison.
        root[form_key] = DictionaryObject({pdf_name("/Fields"): ArrayObject()})
        try:
            updates = list(super().apply(old, new))
        finally:
            del root[form_key]
        yield from updates


_SIGNING_REVISION_POLICY = StandardDiffPolicy(
    global_rules=DEFAULT_DIFF_POLICY.global_rules,
    form_rule=_FirstSignatureFormRule(),
)

def _verify(reader, pdf_bytes):
    try:
        signatures = reader.embedded_signatures
    except SIGNATURE_FORMAT_ERRORS:
        return {"status": ERROR, "signatures": []}

    results = []
    for index, signature in enumerate(signatures):
        try:
            proof = verify_signature(pdf_bytes, signature)
            later_fields = {later.field_name for later in signatures[index + 1:]}
            level = revision_modification_level(
                signature, proof, later_fields, policy=_SIGNING_REVISION_POLICY
            )
        except SIGNATURE_FORMAT_ERRORS:
            return {"status": INVALID, "signatures": results}

        certificate_der = proof.certificate_der
        public_key_der = proof.certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        try:
            registered = SigningCertificate.objects.select_related("key_pair__user").get(
                certificate_der=certificate_der,
            )
        except SigningCertificate.DoesNotExist:
            registered = None
        except SigningCertificate.MultipleObjectsReturned:
            return {"status": INVALID, "signatures": []}

        key = registered.key_pair if registered else None
        identity_matches = key is None or (
            key.purpose == UserKeyPair.SIGNING
            and key.public_fingerprint == sha256(public_key_der).hexdigest()
        )

        if not (
            identity_matches
            and proof.intact
            and proof.valid
            and level != ModificationLevel.OTHER
        ):
            status = INVALID
        elif key is not None and proof.signing_usage_valid and proof.certificate_time_valid:
            status = VALID_RECOGNIZED
        else:
            status = VALID_UNTRUSTED

        results.append({
            "status": status,
            "field_name": signature.field_name,
            "certificate_fingerprint": sha256(certificate_der).hexdigest(),
            "signing_key_id": str(key.pk) if status == VALID_RECOGNIZED else None,
            "signer_id": str(key.user_id) if status == VALID_RECOGNIZED else None,
            "signer": key.user.get_username() if status == VALID_RECOGNIZED else None,
            "signed_at_claimed": proof.claimed_time,
            "coverage": proof.coverage,
            "intact": proof.intact,
            "valid": proof.valid,
        })

    statuses = {result["status"] for result in results}
    status = next(
        (candidate for candidate in (INVALID, VALID_UNTRUSTED, VALID_RECOGNIZED) if candidate in statuses),
        UNSIGNED,
    )
    return {"status": status, "signatures": results}

def verify_managed_pdf(pdf_bytes):
    """Report cryptographic validity, coverage, and registry-backed signer identity."""
    try:
        reader = PdfFileReader(BytesIO(pdf_bytes))
        if reader.encrypted:
            return {"status": ERROR, "signatures": []}
    except Exception:
        return {"status": ERROR, "signatures": []}
    return _verify(reader, pdf_bytes)


def verify_owned_revision(pdf_bytes, original_bytes, owner_id):
    """Require a recognized owner signature on a direct signing revision of the original."""
    if len(pdf_bytes) <= len(original_bytes) or not pdf_bytes.startswith(original_bytes):
        raise SignatureInvalidError("Signed PDF does not extend the selected version")

    try:
        original = PdfFileReader(BytesIO(original_bytes))
        signed = PdfFileReader(BytesIO(pdf_bytes))
        parent_revision = original.total_revisions - 1
        if (
            signed.total_revisions != original.total_revisions + 1
            or signed.xrefs.get_startxref_for_revision(parent_revision) != original.last_startxref
            or signed.last_startxref < len(original_bytes)
        ):
            raise SignatureInvalidError("Signed PDF is not a direct revision of the selected version")
    except SignatureInvalidError:
        raise
    except Exception as exc:
        raise SignatureInvalidError("Could not read the PDF revision history") from exc

    report = _verify(signed, pdf_bytes)
    if report["status"] not in (VALID_RECOGNIZED, VALID_UNTRUSTED):
        raise SignatureInvalidError("Embedded PDF signature failed verification")
    latest = report["signatures"][-1]
    if latest["status"] != VALID_RECOGNIZED or latest["signer_id"] != str(owner_id):
        raise SignatureInvalidError("The final signature must belong to the document owner")

    try:
        diff = _SIGNING_REVISION_POLICY.review_file(signed, parent_revision)
        signature = signed.embedded_signatures[-1]
        original_fields = [entry.field_name for entry in original.embedded_signatures]
        signed_fields = [entry.field_name for entry in signed.embedded_signatures]
        if (
            not isinstance(diff, DiffResult)
            or diff.modification_level > ModificationLevel.FORM_FILLING
            or diff.changed_form_fields - {latest["field_name"]}
            or signature.byte_range[1] < len(original_bytes)
            or signature.signed_revision != parent_revision + 1
            or signed_fields[:-1] != original_fields
            or latest["field_name"] in original_fields
        ):
            raise SignatureInvalidError("The signed revision contains changes outside the new signature")
    except SignatureInvalidError:
        raise
    except Exception as exc:
        raise SignatureInvalidError("Could not compare the PDF revisions") from exc
    return latest
