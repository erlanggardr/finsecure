from cryptography import x509
from cryptography.hazmat.primitives import serialization
from django.db import transaction
from django.utils import timezone
from pyhanko.pdf_utils.misc import PdfError
from pyhanko.sign.general import SigningError

from key_management.errors import (
    ConflictError,
    ForbiddenError,
    KeyNotFoundError,
    SignatureInvalidError,
    UnsupportedPdfError,
)
from key_management.models import UserKeyPair
from key_management.services import (
    KeyPurpose,
    UnlockContext,
    UnlockScope,
    generate_user_keypair,
    get_active_public_key,
    unlock_private_key,
)
from vault.versions import read_owned_version, save_signed_version

from .certificates import make_certificate
from .models import SigningCertificate
from .pdf_signer import sign_pdf
from .verification import VALID_RECOGNIZED, VALID_UNTRUSTED, verify_managed_pdf

_SIGNING_SCOPES = (UnlockScope.KEY_SIGN, UnlockScope.KEY_MANAGE, UnlockScope.KEY_WRAP)


def ensure_signing_key(user, context, create_missing=False):
    try:
        return get_active_public_key(user.pk, KeyPurpose.SIGNING)
    except KeyNotFoundError:
        if create_missing is not True:
            raise

    try:
        return generate_user_keypair(user.pk, KeyPurpose.SIGNING, context, rotate=False)
    except ConflictError as conflict:
        # Another request may have provisioned the active key first.
        try:
            return get_active_public_key(user.pk, KeyPurpose.SIGNING)
        except KeyNotFoundError:
            raise conflict from None


@transaction.atomic
def _current_certificate(user, key_id, handle):
    # Serialize issuance per key and retain prior certificate bytes for verification.
    key = UserKeyPair.objects.select_for_update().get(pk=key_id)
    record = key.signing_certificates.order_by("-pk").first()
    if record is not None:
        certificate = x509.load_der_x509_certificate(bytes(record.certificate_der))
        if certificate.not_valid_before_utc <= timezone.now() < certificate.not_valid_after_utc:
            return certificate

    name = user.get_full_name().strip() or user.get_username()
    certificate = make_certificate(handle, name)
    SigningCertificate.objects.create(
        key_pair=key,
        certificate_der=certificate.public_bytes(serialization.Encoding.DER),
    )
    return certificate


def _sign_with_context(user, context, pdf_bytes, options, create_missing):
    key_ref = ensure_signing_key(user, context, create_missing=create_missing)
    with unlock_private_key(user.pk, key_ref.key_id, KeyPurpose.SIGNING, context) as handle:
        certificate = _current_certificate(user, key_ref.key_id, handle)
        try:
            result = sign_pdf(pdf_bytes, handle, certificate, options)
        except (PdfError, SigningError, ValueError, NotImplementedError) as exc:
            raise UnsupportedPdfError("This PDF cannot be signed") from exc
    result["signing_key_id"] = key_ref.key_id
    return result


def sign_pdf_for_user(user, password, pdf_bytes, options, *, create_missing=False):
    """Sign bytes for an authenticated user with optional confirmed key creation."""
    if not user.is_authenticated or not user.is_active:
        raise ForbiddenError("Auth is required")
    with UnlockContext.from_password(user, password, scopes=_SIGNING_SCOPES) as context:
        result = _sign_with_context(user, context, pdf_bytes, options, create_missing)

    report = verify_managed_pdf(result["bytes"])
    if (
        report["status"] not in (VALID_RECOGNIZED, VALID_UNTRUSTED)
        or report["signatures"][-1]["signing_key_id"] != result["signing_key_id"]
    ):
        raise SignatureInvalidError("Signed PDF did not pass verification")
    return result


def sign_owned_document(user, version_id, password, options, create_missing_key=False):
    """Authenticate, sign the selected vault version, and persist the verified revision."""
    if not user.is_authenticated or not user.is_active:
        raise ForbiddenError("Auth is required")
    with UnlockContext.from_password(user, password, scopes=_SIGNING_SCOPES) as context:
        original = read_owned_version(user, version_id, context)
        if original.content_type != "application/pdf" or not original.data.startswith(b"%PDF-"):
            raise UnsupportedPdfError("Only PDF document versions can be signed")
        result = _sign_with_context(user, context, original.data, options, create_missing_key)
        return save_signed_version(user, original.version_id, result["bytes"], context)
