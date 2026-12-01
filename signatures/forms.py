from django import forms

from vault.versions import MAX_SIGNED_PDF_BYTES


class SignDocumentForm(forms.Form):
    version_id = forms.ChoiceField(label="PDF version")
    reason = forms.CharField(max_length=200, required=False)
    password = forms.CharField(label="Vault password", strip=False, widget=forms.PasswordInput)
    create_missing_key = forms.BooleanField(
        label="Create a signing key if I do not have one",
        required=False,
        help_text="FinSecure encrypts the private key in your vault. This key is separate from sharing keys.",
    )

    def __init__(self, *args, versions, has_signing_key, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["version_id"].choices = [
            (version.version_id, f"{version.filename} · v{version.ordinal}") for version in versions
        ]
        if has_signing_key:
            del self.fields["create_missing_key"]


class VerifyPdfForm(forms.Form):
    pdf = forms.FileField(
        label="PDF file",
        widget=forms.ClearableFileInput(attrs={"accept": ".pdf,application/pdf"}),
    )

    def clean_pdf(self):
        pdf = self.cleaned_data["pdf"]
        if pdf.size > MAX_SIGNED_PDF_BYTES:
            raise forms.ValidationError("Select a PDF up to 25 MB.")
        return pdf
