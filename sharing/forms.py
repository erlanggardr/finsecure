from django import forms

from key_management.types import MAX_ENVELOPE_JSON_BYTES

from .services import MAX_GRANT_DURATION_DAYS


class PasswordForm(forms.Form):
    password = forms.CharField(label="Vault password", strip=False, widget=forms.PasswordInput)


class CreateSharingKeyForm(PasswordForm):
    consent = forms.BooleanField(label="Create a sharing key to receive encrypted document grants")


class ShareRequestForm(forms.Form):
    items = forms.MultipleChoiceField(label="Document versions", widget=forms.CheckboxSelectMultiple)
    reason = forms.CharField(max_length=500, widget=forms.Textarea(attrs={"rows": 3}))

    def __init__(self, *args, versions, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["items"].choices = versions


class ApproveShareForm(PasswordForm):
    items = forms.MultipleChoiceField(label="Versions to share", widget=forms.CheckboxSelectMultiple)
    days = forms.IntegerField(label="Access duration in days", min_value=1, max_value=MAX_GRANT_DURATION_DAYS, initial=7)
    consent = forms.BooleanField(label="Allow this officer to download the selected versions")

    def __init__(self, *args, versions, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["items"].choices = versions
        self.order_fields(["items", "days", "consent", "password"])


class ImportEnvelopeForm(PasswordForm):
    envelope = forms.FileField(
        label="Encrypted key envelope",
        widget=forms.ClearableFileInput(attrs={"accept": ".json,application/json"}),
    )

    def clean_envelope(self):
        upload = self.cleaned_data["envelope"]
        if upload.size > MAX_ENVELOPE_JSON_BYTES:
            raise forms.ValidationError("The key envelope is too large.")
        return upload.read()
