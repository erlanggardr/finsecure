import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import skipUnless
from unittest.mock import patch

from cryptography import x509
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from pyhanko.pdf_utils.generic import NumberObject, pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

from key_management.errors import KeyNotFoundError, LockedError, NotFoundError, SignatureInvalidError
from key_management.models import UserKeyPair
from key_management.services import UnlockContext
from sharing.tests.crypto_fixtures import make_synthetic_pdf
from signatures.models import SigningCertificate
from signatures.pdf_signer import sign_pdf
from signatures.services import sign_owned_document, sign_pdf_for_user
from signatures.verification import ERROR, INVALID, UNSIGNED, VALID_RECOGNIZED, VALID_UNTRUSTED, verify_managed_pdf
from vault import storage
from vault.models import DocumentVersion
from vault.service import provision_user_key
from vault.versions import read_owned_version, save_signed_version


class ManagedSigningTests(TestCase):
    password = "test-vault-password"
    options = SimpleNamespace(reason="Loan application")

    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.owner = User.objects.create_user("signer", password=cls.password)
        cls.other = User.objects.create_user("other", password=cls.password)
        muk = provision_user_key(cls.owner, cls.password)
        provision_user_key(cls.other, cls.password)
        cls.pdf = make_synthetic_pdf("Original PDF")
        obj = storage.store_file(cls.owner, muk, storage.OFFICE, "legacy.pdf", cls.pdf)
        cls.original = DocumentVersion.objects.get(stored_object=obj)
        DocumentVersion.objects.filter(pk=cls.original.pk).update(filename="", content_type="")

    def test_owned_signing_requires_password_consent_and_ownership(self):
        with self.assertRaises(LockedError):
            sign_owned_document(self.owner, self.original.pk, "wrong", self.options, True)
        with self.assertRaises(NotFoundError):
            sign_owned_document(self.other, self.original.pk, self.password, self.options, True)
        with self.assertRaises(KeyNotFoundError):
            sign_owned_document(self.owner, self.original.pk, self.password, self.options)
        self.assertFalse(UserKeyPair.objects.exists())
        self.assertEqual(DocumentVersion.objects.count(), 1)

        first = sign_owned_document(self.owner, self.original.pk, self.password, self.options, True)
        second = sign_owned_document(self.owner, first.version_id, self.password, self.options)
        with UnlockContext.from_password(self.owner, self.password) as context:
            original = read_owned_version(self.owner, self.original.pk, context)
            signed = read_owned_version(self.owner, second.version_id, context)
        self.assertEqual(original.data, self.pdf)
        self.assertEqual(second.parent_version_id, first.version_id)
        self.assertEqual(DocumentVersion.objects.get(pk=first.version_id).filename, "")
        report = verify_managed_pdf(signed.data)
        self.assertEqual(report["status"], VALID_RECOGNIZED)
        self.assertEqual(len(report["signatures"]), 2)
        self.assertEqual({entry["signer_id"] for entry in report["signatures"]}, {str(self.owner.pk)})
        self.assertEqual(UserKeyPair.objects.get().purpose, UserKeyPair.SIGNING)

    def test_verification_detects_untrusted_tampered_and_mismatched_signers(self):
        result = sign_pdf_for_user(self.owner, self.password, self.pdf, self.options, create_missing=True)
        signed = result["bytes"]
        self.assertEqual(verify_managed_pdf(self.pdf)["status"], UNSIGNED)
        self.assertEqual(verify_managed_pdf(b"not a PDF")["status"], ERROR)
        self.assertEqual(verify_managed_pdf(signed)["status"], VALID_RECOGNIZED)
        self.assertEqual(verify_managed_pdf(signed.replace(b"Original PDF", b"Modified PDF"))["status"], INVALID)
        self.assertEqual(verify_managed_pdf(signed + b"\n% unsigned suffix\n")["status"], INVALID)

        UserKeyPair.objects.filter(pk=result["signing_key_id"]).update(public_fingerprint="0" * 64)
        self.assertEqual(verify_managed_pdf(signed)["status"], INVALID)
        SigningCertificate.objects.all().delete()
        self.assertEqual(verify_managed_pdf(signed)["status"], VALID_UNTRUSTED)

    def test_valid_signature_cannot_persist_a_revision_that_changes_the_page(self):
        def rotate_page(stream):
            writer = IncrementalPdfFileWriter(stream)
            page, _ = writer.find_page_for_modification(0)
            page.get_object()[pdf_name("/Rotate")] = NumberObject(90)
            writer.mark_update(page)
            return writer

        def sign_changed_pdf(*args):
            with patch("signatures.pdf_signer.IncrementalPdfFileWriter", side_effect=rotate_page):
                return sign_pdf(*args)

        with patch("signatures.services.sign_pdf", side_effect=sign_changed_pdf):
            changed = sign_pdf_for_user(self.owner, self.password, self.pdf, self.options, create_missing=True)
        self.assertEqual(verify_managed_pdf(changed["bytes"])["status"], VALID_RECOGNIZED)
        with UnlockContext.from_password(self.owner, self.password) as context:
            with self.assertRaises(SignatureInvalidError):
                save_signed_version(self.owner, self.original.pk, changed["bytes"], context)
        self.assertEqual(DocumentVersion.objects.count(), 1)

    def test_certificate_renewal_keeps_historical_signatures_recognized(self):
        historical_time = timezone.now() - timedelta(days=31)
        with (
            patch("signatures.certificates.datetime", wraps=datetime) as certificate_clock,
            patch("pyhanko.sign.signers.pdf_signer.datetime", wraps=datetime) as signer_clock,
        ):
            certificate_clock.now.return_value = historical_time
            signer_clock.now.return_value = historical_time
            first = sign_pdf_for_user(self.owner, self.password, self.pdf, self.options, create_missing=True)

        historical = x509.load_der_x509_certificate(bytes(SigningCertificate.objects.get().certificate_der))
        self.assertLess(historical.not_valid_after_utc, timezone.now())
        second = sign_pdf_for_user(self.owner, self.password, self.pdf, self.options)
        self.assertEqual(first["signing_key_id"], second["signing_key_id"])
        self.assertNotEqual(first["certificate_fingerprint"], second["certificate_fingerprint"])
        self.assertEqual(SigningCertificate.objects.count(), 2)
        self.assertEqual(verify_managed_pdf(first["bytes"])["status"], VALID_RECOGNIZED)
        self.assertEqual(verify_managed_pdf(second["bytes"])["status"], VALID_RECOGNIZED)

    @skipUnless(shutil.which("pdfsig"), "Poppler pdfsig is unavailable")
    def test_external_pdf_validator_accepts_signature(self):
        result = sign_pdf_for_user(self.owner, self.password, self.pdf, self.options, create_missing=True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "signed.pdf"
            path.write_bytes(result["bytes"])
            verified = subprocess.run(["pdfsig", "-nocert", str(path)], check=True, capture_output=True, text=True)
        self.assertIn("Signature is Valid", verified.stdout)
