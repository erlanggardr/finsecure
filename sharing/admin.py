"""Read-only admin registrations for sharing state and append-only audit logs."""

from django import forms
from django.contrib import admin

from .models import (
    LoanOfficerAssignment,
    RecipientKeyImport,
    RequestedItem,
    ShareAuditEvent,
    ShareGrant,
    SharedItem,
    ShareRequest,
)
from .permissions import is_lending_officer


class ReadOnlyAdmin(admin.ModelAdmin):
    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


class LoanOfficerAssignmentForm(forms.ModelForm):
    class Meta:
        model = LoanOfficerAssignment
        fields = "__all__"

    def clean(self):
        cleaned_data = super().clean()
        officer = cleaned_data.get("officer")
        requires_officer_role = (
            self.instance._state.adding or cleaned_data.get("is_active") or "officer" in self.changed_data
        )
        if officer and requires_officer_role and not is_lending_officer(officer):
            self.add_error(
                "officer", "Select an active lending officer. Add the user to the lending_officer group first."
            )
        return cleaned_data


@admin.register(LoanOfficerAssignment)
class LoanOfficerAssignmentAdmin(admin.ModelAdmin):
    form = LoanOfficerAssignmentForm
    list_display = ("id", "loan_id", "borrower", "officer", "is_active", "created_at")
    list_filter = ("is_active",)
    search_fields = ("loan_id", "borrower__username", "officer__username")


@admin.register(ShareRequest)
class ShareRequestAdmin(ReadOnlyAdmin):
    list_display = ("id", "loan_id", "borrower", "requester", "state", "created_at", "decided_at")
    list_filter = ("state",)
    search_fields = ("loan_id", "borrower__username", "requester__username")


@admin.register(RequestedItem)
class RequestedItemAdmin(ReadOnlyAdmin):
    list_display = ("id", "request", "original_version", "created_at")


@admin.register(ShareGrant)
class ShareGrantAdmin(ReadOnlyAdmin):
    list_display = (
        "id",
        "owner",
        "recipient",
        "state",
        "expires_at",
        "recipient_key_id",
        "created_at",
        "revoked_at",
    )
    list_filter = ("state",)
    exclude = ("owner_wrapped_ssk", "issued_envelope_json", "recipient_public_pem")


@admin.register(SharedItem)
class SharedItemAdmin(ReadOnlyAdmin):
    list_display = (
        "id",
        "grant",
        "source_version_uid",
        "filename",
        "content_type",
        "byte_length",
        "is_signed",
        "created_at",
    )
    exclude = ("nonce", "storage_ref")


@admin.register(RecipientKeyImport)
class RecipientKeyImportAdmin(ReadOnlyAdmin):
    list_display = ("id", "grant", "recipient", "recipient_key_id", "imported_at")
    exclude = ("recipient_wrapped_ssk",)


@admin.register(ShareAuditEvent)
class ShareAuditEventAdmin(ReadOnlyAdmin):
    list_display = (
        "id",
        "created_at",
        "event_type",
        "outcome",
        "reason_code",
        "actor",
        "request_id",
        "grant_id",
        "version_id",
    )
    list_filter = ("event_type", "outcome")
    search_fields = ("reason_code", "request_id", "grant_id", "version_id")
