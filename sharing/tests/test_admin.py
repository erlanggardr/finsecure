from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from django.urls import reverse

from sharing.models import LoanOfficerAssignment
from vault.models import StoredObject
from vault.tests.support import no_manifest


@no_manifest
class LoanOfficerAssignmentAdminTests(TestCase):
    def test_assignment_requires_officer_role(self):
        User = get_user_model()
        admin = User.objects.create_superuser("admin")
        borrower = User.objects.create_user("borrower")
        officer = User.objects.create_user("officer")
        loan = StoredObject.objects.create(owner=borrower, category=StoredObject.LOAN, plain_size=0)
        self.client.force_login(admin)
        url = reverse("admin:sharing_loanofficerassignment_add")
        data = {"loan_id": str(loan.pk), "borrower": borrower.pk, "officer": admin.pk, "is_active": "on"}

        response = self.client.post(url, data)
        self.assertContains(response, "Select an active lending officer.")
        self.assertFalse(LoanOfficerAssignment.objects.exists())

        group = Group.objects.get(name="lending_officer")
        officer.groups.add(group)
        data["officer"] = officer.pk
        self.assertEqual(self.client.post(url, data).status_code, 302)
        assignment = LoanOfficerAssignment.objects.get(officer=officer, is_active=True)

        officer.groups.remove(group)
        data.pop("is_active")
        url = reverse("admin:sharing_loanofficerassignment_change", args=[assignment.pk])
        self.assertEqual(self.client.post(url, data).status_code, 302)
        assignment.refresh_from_db()
        self.assertFalse(assignment.is_active)
