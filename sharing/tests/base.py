"""Shared Django test base and fixtures for secure sharing tests."""

from __future__ import annotations

import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from Crypto.PublicKey import RSA
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase, TransactionTestCase, override_settings

from sharing.crypto import override_crypto_backend
from sharing.models import LoanOfficerAssignment
from sharing.storage import PrivateCiphertextStorage, override_private_storage
from vault import service as vault_service
from vault import storage as vault_storage
from vault.models import DocumentVersion

from .crypto_fixtures import (
    TestCryptoBackend,
    TestUnlockContext,
    make_synthetic_pdf,
    make_synthetic_png,
)

# Pre-generate 3 real RSA-3072 keys once per test process for fast real-OAEP tests.
_RSA_POOL = [RSA.generate(3072) for _ in range(3)]


class SharingTestMixin:
    """Common setup: borrower Alice, assigned officer Bob, unassigned officer Carol, borrower Dave."""

    def _setup_sharing_fixtures(self) -> None:
        self._tmpdir = tempfile.mkdtemp(prefix="finsecure_sharing_test_")
        self._vault_tmpdir = tempfile.mkdtemp(prefix="finsecure_vault_test_")
        self.addCleanup(shutil.rmtree, self._tmpdir, True)
        self.addCleanup(shutil.rmtree, self._vault_tmpdir, True)

        self._media_override = override_settings(
            MEDIA_ROOT=self._vault_tmpdir,
            SHARING_STORAGE_ROOT=self._tmpdir,
        )
        self._media_override.enable()
        self.addCleanup(self._media_override.disable)

        self.private_storage = PrivateCiphertextStorage(self._tmpdir)
        self._storage_ctx = override_private_storage(self.private_storage)
        self._storage_ctx.__enter__()
        self.addCleanup(self._storage_ctx.__exit__, None, None, None)

        self.crypto = TestCryptoBackend()
        self._crypto_ctx = override_crypto_backend(self.crypto)
        self._crypto_ctx.__enter__()
        self.addCleanup(self._crypto_ctx.__exit__, None, None, None)

        User = get_user_model()
        self.officer_group, _ = Group.objects.get_or_create(name="lending_officer")

        self.alice = User.objects.create_user(username="alice", password="AlicePassword!1")
        self.bob = User.objects.create_user(username="bob_officer", password="BobPassword!1")
        self.bob.groups.add(self.officer_group)
        self.carol = User.objects.create_user(username="carol_officer", password="CarolPassword!1")
        self.carol.groups.add(self.officer_group)
        self.dave = User.objects.create_user(username="dave_borrower", password="DavePassword!1")

        self.alice_muk = vault_service.provision_user_key(self.alice, "AlicePassword!1")
        self.bob_muk = vault_service.provision_user_key(self.bob, "BobPassword!1")
        self.carol_muk = vault_service.provision_user_key(self.carol, "CarolPassword!1")
        self.dave_muk = vault_service.provision_user_key(self.dave, "DavePassword!1")

        self.alice_ctx = TestUnlockContext(self.alice.pk, self.alice_muk)
        self.bob_ctx = TestUnlockContext(self.bob.pk, self.bob_muk)
        self.carol_ctx = TestUnlockContext(self.carol.pk, self.carol_muk)
        self.dave_ctx = TestUnlockContext(self.dave.pk, self.dave_muk)

        self.bob_key = self.crypto.provision_user_keypair(
            self.bob.pk, "SHARING", self.bob_ctx, rsa_key=_RSA_POOL[0]
        )
        self.carol_key = self.crypto.provision_user_keypair(
            self.carol.pk, "SHARING", self.carol_ctx, rsa_key=_RSA_POOL[1]
        )
        self.alice_key = self.crypto.provision_user_keypair(
            self.alice.pk, "SHARING", self.alice_ctx, rsa_key=_RSA_POOL[2]
        )

        with patch("vault.storage.kyc_missing", return_value=[]):
            loan = vault_storage.store_loan(self.alice, self.alice_muk, 500_000, "business")
        self.loan_id = str(loan.pk)
        self.loan_version_id = str(loan.document_version.pk)
        self.assignment = LoanOfficerAssignment.objects.create(
            loan_id=self.loan_id,
            borrower=self.alice,
            officer=self.bob,
            is_active=True,
        )

        # Synthetic vault uploads by Alice (two PDFs + one PNG image) and Dave (one PDF).
        self.pdf1_bytes = make_synthetic_pdf("Alice Payslip January")
        self.pdf2_bytes = make_synthetic_pdf("Alice Tax Return 2026")
        self.img_bytes = make_synthetic_png()
        self.dave_pdf_bytes = make_synthetic_pdf("Dave Confidential Payslip")

        self.alice_pdf1_obj = vault_storage.store_file(
            self.alice, self.alice_muk, vault_storage.OFFICE, "payslip.pdf", self.pdf1_bytes
        )
        self.alice_pdf2_obj = vault_storage.store_file(
            self.alice, self.alice_muk, vault_storage.OFFICE, "tax_return.pdf", self.pdf2_bytes
        )
        self.alice_img_obj = vault_storage.store_file(
            self.alice, self.alice_muk, vault_storage.ID_CARD, "ktp.png", self.img_bytes
        )
        self.dave_pdf_obj = vault_storage.store_file(
            self.dave, self.dave_muk, vault_storage.OFFICE, "dave_payslip.pdf", self.dave_pdf_bytes
        )

        self.alice_pdf1_ver = DocumentVersion.objects.get(stored_object=self.alice_pdf1_obj)
        self.alice_pdf2_ver = DocumentVersion.objects.get(stored_object=self.alice_pdf2_obj)
        self.alice_img_ver = DocumentVersion.objects.get(stored_object=self.alice_img_obj)
        self.dave_pdf_ver = DocumentVersion.objects.get(stored_object=self.dave_pdf_obj)

        self.base_now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        self.default_expiry = self.base_now + timedelta(hours=24)


class SharingTestCase(SharingTestMixin, TestCase):
    def setUp(self):
        super().setUp()
        self._setup_sharing_fixtures()


class SharingTransactionTestCase(SharingTestMixin, TransactionTestCase):
    def setUp(self):
        super().setUp()
        self._setup_sharing_fixtures()
