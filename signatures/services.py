from cryptography import x509
from cryptography.hazmat.primitives import serialization

from key_management.services import (
    UnlockContext,
    KeyPurpose,
    UnlockScope,
    get_active_public_key,
    unlock_private_key,
)

from key_management.errors import ForbiddenError, SignatureInvalidError
from .pdf_verifier import verify

from .certificates import make_certificate
from .models import SigningCertificate
from .pdf_signer import sign_pdf

def sign_pdf_for_user(user, password, pdf_bytes, options):
    if not user.is_authenticated:
        raise ForbiddenError("Auth is required")
    with UnlockContext.from_password(user, password, scopes=[UnlockScope.KEY_SIGN]) as context:
        key_ref=get_active_public_key(user.pk, KeyPurpose.SIGNING)

        with unlock_private_key(user.pk, key_ref.key_id, KeyPurpose.SIGNING, context) as handle:
            name=user.get_full_name().strip() or user.get_username()
            record, _ = SigningCertificate.objects.get_or_create(
                key_pair_id=key_ref.key_id,
                defaults={"certificate_der": lambda: make_certificate(handle, name).public_bytes(serialization.Encoding.DER)},
            )
            certificate = x509.load_der_x509_certificate(bytes(record.certificate_der))
            result = sign_pdf(pdf_bytes, handle, certificate, options)
            if not verify(result["bytes"], certificate)["bottom_line"]:
                raise SignatureInvalidError("Signed PDF didn't pass")
            result["signing_key_id"] = key_ref.key_id
            return result