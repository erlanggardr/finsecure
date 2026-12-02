from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from key_management.models import UserKeyPair
from sharing.models import LoanOfficerAssignment, ShareGrant, ShareRequest
from signatures.verification import VALID_RECOGNIZED, verify_managed_pdf
from vault import storage
from vault.models import DocumentVersion
from vault.service import provision_user_key
from vault.tests.support import no_manifest

from .crypto_fixtures import make_synthetic_pdf


@no_manifest
class DocumentWorkflowTests(TestCase):
    password = "WorkflowPassword!1"

    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.borrower = User.objects.create_user("borrower", password=cls.password)
        cls.officer = User.objects.create_user("officer", password=cls.password)
        cls.outsider = User.objects.create_user("outsider", password=cls.password)
        officers = Group.objects.get(name="lending_officer")
        cls.officer.groups.add(officers)
        cls.outsider.groups.add(officers)

        muk = provision_user_key(cls.borrower, cls.password)
        provision_user_key(cls.officer, cls.password)
        provision_user_key(cls.outsider, cls.password)
        with patch("vault.storage.kyc_missing", return_value=[]):
            loan = storage.store_loan(cls.borrower, muk, 500_000, "business")
        cls.assignment = LoanOfficerAssignment.objects.create(
            loan_id=str(loan.pk), borrower=cls.borrower, officer=cls.officer,
        )
        cls.pdf = make_synthetic_pdf("Loan attachment")
        obj = storage.store_file(cls.borrower, muk, storage.OFFICE, "application.pdf", cls.pdf)
        cls.original = DocumentVersion.objects.get(stored_object=obj)

    def setUp(self):
        cache.clear()
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(override_settings(SHARING_STORAGE_ROOT=Path(directory) / "shares"))
        self.borrower_browser = self._login(self.borrower)
        self.officer_browser = self._login(self.officer)
        self.outsider_browser = self._login(self.outsider)

    def _login(self, user):
        browser = Client(enforce_csrf_checks=True, HTTP_HOST="127.0.0.1")
        browser.get("/accounts/login/")
        response = self._post(browser, "/accounts/login/", {"login": user.username, "password": self.password})
        self.assertEqual(response.status_code, 302)
        return browser

    def _post(self, browser, url, data):
        csrf = browser.cookies["csrftoken"].value
        return browser.post(url, {**data, "csrfmiddlewaretoken": csrf})

    def test_borrower_signs_and_shares_the_exact_pdf_with_assigned_officer(self):
        dashboard = reverse("sharing:dashboard")
        sign = reverse("signatures:sign")
        self.assertContains(self.borrower_browser.get(dashboard), "Borrower dashboard")
        self.assertContains(self.officer_browser.get(dashboard), "Officer dashboard")
        self.assertContains(self.borrower_browser.get(sign), "application.pdf")
        self.assertContains(self.borrower_browser.get(sign), "Create a signing key")

        payload = {"version_id": str(self.original.pk), "password": self.password}
        self.assertContains(self._post(self.borrower_browser, sign, payload), "Confirm signing key creation")
        self.assertFalse(UserKeyPair.objects.exists())
        self.assertContains(
            self._post(self.borrower_browser, sign, {**payload, "password": "wrong", "create_missing_key": "on"}),
            "vault password is incorrect",
        )
        self.assertRedirects(
            self._post(self.borrower_browser, sign, {**payload, "create_missing_key": "on"}), sign,
        )
        signed = DocumentVersion.objects.get(owner=self.borrower, is_signed=True)
        signed_url = reverse("signatures:download", args=[signed.pk])
        signed_download = self.borrower_browser.get(signed_url)
        self.assertEqual(signed_download.status_code, 200)
        self.assertIn("no-store", signed_download.headers["Cache-Control"])
        self.assertEqual(self.officer_browser.get(signed_url).status_code, 404)
        self.assertTrue(signed_download.content.startswith(self.pdf))

        key_url = reverse("sharing:create_sharing_key")
        self.assertRedirects(self._post(self.officer_browser, key_url, {"password": self.password}), dashboard)
        self.assertFalse(UserKeyPair.objects.filter(user=self.officer).exists())
        self.assertRedirects(
            self._post(self.officer_browser, key_url, {"password": self.password, "consent": "on"}), dashboard,
        )
        self.assertEqual(UserKeyPair.objects.get(user=self.officer).purpose, UserKeyPair.SHARING)

        request_url = reverse("sharing:request", args=[self.assignment.pk])
        default_request = self.officer_browser.get(request_url)
        self.assertContains(default_request, "Signed · Latest")
        self.assertNotContains(default_request, str(self.original.pk))
        self.assertNotContains(default_request, "application.pdf")
        self.assertEqual(self.outsider_browser.get(request_url).status_code, 404)
        history_url = f"{request_url}?history=1"
        self.assertContains(self.officer_browser.get(history_url), str(self.original.pk))
        self.assertRedirects(
            self._post(self.officer_browser, history_url, {
                "items": [str(signed.pk), str(self.original.pk)], "reason": "Review loan PDF",
            }),
            dashboard,
        )

        share_request = ShareRequest.objects.get()
        review = reverse("sharing:review", args=[share_request.pk])
        self.assertContains(self.borrower_browser.get(review), "application.pdf")
        self.assertContains(self.borrower_browser.get(review), "application_signed_v2.pdf")
        self.assertEqual(self.officer_browser.get(review).status_code, 404)
        approval = {"items": [str(signed.pk)], "days": 7, "password": self.password, "decision": "approve"}
        self.assertEqual(self.borrower_browser.post(review, approval).status_code, 403)
        self.assertContains(self._post(self.borrower_browser, review, approval), "This field is required")
        self.assertFalse(ShareGrant.objects.exists())
        approved = self._post(self.borrower_browser, review, {**approval, "consent": "on"})
        grant = ShareGrant.objects.get()
        export = reverse("sharing:export", args=[grant.pk])
        self.assertRedirects(approved, export)
        self.assertEqual(self.officer_browser.get(export).status_code, 404)
        exported = self._post(self.borrower_browser, export, {"password": self.password})
        self.assertEqual(exported.status_code, 200)
        self.assertEqual(exported.headers["Content-Type"], "application/json")

        item = grant.shared_items.get()
        shared_url = reverse("sharing:download", args=[grant.pk, item.pk])
        self.assertNotContains(self.officer_browser.get(dashboard), "application_signed_v2.pdf")
        self.assertEqual(self.outsider_browser.get(shared_url).status_code, 404)
        self.assertRedirects(self.officer_browser.get(shared_url), dashboard)
        imported = self._post(self.officer_browser, reverse("sharing:import"), {
            "password": self.password,
            "envelope": SimpleUploadedFile("key.json", exported.content, "application/json"),
        })
        self.assertRedirects(imported, dashboard)
        self.assertContains(self.officer_browser.get(dashboard), "application_signed_v2.pdf")
        self.assertNotContains(self.officer_browser.get(dashboard), "application.pdf")
        self.assertRedirects(
            self._post(self.borrower_browser, sign, {"version_id": str(signed.pk), "password": self.password}), sign,
        )
        self.assertTrue(DocumentVersion.objects.filter(parent_version=signed, is_signed=True).exists())
        self.assertNotContains(self.officer_browser.get(dashboard), "application_signed_v2_signed_v3.pdf")
        self.assertEqual(grant.shared_items.get().source_version_uid, signed.pk)

        shared = self.officer_browser.get(shared_url)
        self.assertEqual(shared.content, signed_download.content)
        self.assertEqual(verify_managed_pdf(shared.content)["status"], VALID_RECOGNIZED)
        verified = self._post(self.officer_browser, reverse("signatures:verify"), {
            "pdf": SimpleUploadedFile("signed.pdf", shared.content, "application/pdf"),
        })
        self.assertContains(verified, "Valid signature from a recognized FinSecure signer")
        self.assertContains(verified, self.borrower.username)
        self.assertContains(verified, "Signer-reported time")
        self.assertContains(verified, "No independent timestamp was verified")

        revoke = reverse("sharing:revoke", args=[grant.pk])
        self.assertContains(self.borrower_browser.get(dashboard), "Revoke access")
        self.assertEqual(self.borrower_browser.get(revoke).status_code, 405)
        self.assertEqual(self.borrower_browser.post(revoke).status_code, 403)
        self.assertEqual(self._post(self.officer_browser, revoke, {}).status_code, 404)
        self.assertRedirects(self._post(self.borrower_browser, revoke, {}), dashboard)
        grant.refresh_from_db()
        self.assertEqual(grant.state, ShareGrant.REVOKED)
        self.assertNotContains(self.officer_browser.get(dashboard), "application_signed_v2.pdf")
        self.assertRedirects(self.officer_browser.get(shared_url), dashboard)

    def test_rejection_creates_no_grant(self):
        request_url = reverse("sharing:request", args=[self.assignment.pk])
        self._post(self.officer_browser, request_url, {"items": [str(self.original.pk)], "reason": "Review original"})
        share_request = ShareRequest.objects.get()
        response = self._post(
            self.borrower_browser, reverse("sharing:review", args=[share_request.pk]), {"decision": "reject"},
        )
        self.assertRedirects(response, reverse("sharing:dashboard"))
        share_request.refresh_from_db()
        self.assertEqual(share_request.state, ShareRequest.REJECTED)
        self.assertFalse(ShareGrant.objects.exists())
        self.assertContains(self.officer_browser.get(reverse("sharing:dashboard")), "Rejected")

    def test_only_requesting_officer_can_cancel_pending_request(self):
        dashboard = reverse("sharing:dashboard")
        request_url = reverse("sharing:request", args=[self.assignment.pk])
        self._post(self.officer_browser, request_url, {"items": [str(self.original.pk)], "reason": "Review original"})
        share_request = ShareRequest.objects.get()
        cancel = reverse("sharing:cancel", args=[share_request.pk])
        self.assertContains(self.officer_browser.get(dashboard), "Cancel request")
        self.assertEqual(self.officer_browser.get(cancel).status_code, 405)
        self.assertEqual(self.officer_browser.post(cancel).status_code, 403)
        self.assertEqual(self._post(self.outsider_browser, cancel, {}).status_code, 404)
        self.assertEqual(self._post(self.borrower_browser, cancel, {}).status_code, 404)
        self.assertRedirects(self._post(self.officer_browser, cancel, {}), dashboard)
        share_request.refresh_from_db()
        self.assertEqual(share_request.state, ShareRequest.CANCELLED)
        self.assertNotContains(self.officer_browser.get(dashboard), "Cancel request")
