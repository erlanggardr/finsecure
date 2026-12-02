from allauth.account.forms import ChangePasswordForm, LoginForm, SignupForm
from django import forms

from . import service, storage


class VaultLoginForm(LoginForm):
    def login(self, request, redirect_url=None):
        muk = service.unlock_user(self.user, self.cleaned_data["password"])
        if muk is not None:
            request._vault_muk = muk
        return super().login(request, redirect_url)


class VaultSignupForm(SignupForm):
    def save(self, request):
        user = super().save(request)
        request._vault_muk = service.provision_user_key(user, self.cleaned_data["password1"])
        return user


class VaultChangePasswordForm(ChangePasswordForm):
    def save(self):
        old_password = self.cleaned_data["oldpassword"]
        new_password = self.cleaned_data["password1"]
        super().save()
        service.change_password(self.user, old_password, new_password)


class ProfileForm(forms.Form):
    full_name = forms.CharField(label="Full legal name", max_length=120)
    nik = forms.CharField(label="NIK (national ID number)", min_length=16, max_length=16)
    mother_maiden_name = forms.CharField(label="Mother's maiden name", max_length=120)
    date_of_birth = forms.DateField(label="Date of birth", widget=forms.DateInput(attrs={"type": "date"}))
    address = forms.CharField(label="Residential address", max_length=300, widget=forms.Textarea(attrs={"rows": 2}))
    bank_account = forms.CharField(label="Bank account number", max_length=32)
    net_worth = forms.DecimalField(label="Declared net worth (IDR)", min_value=0, max_digits=18, decimal_places=0)

    def clean_nik(self):
        nik = self.cleaned_data["nik"].strip()
        if not nik.isdigit():
            raise forms.ValidationError("NIK must be 16 digits.")
        return nik

    def clean_bank_account(self):
        value = self.cleaned_data["bank_account"].strip()
        if not value.replace("-", "").isdigit():
            raise forms.ValidationError("Use digits only.")
        return value

    def to_fields(self) -> dict:
        data = dict(self.cleaned_data)
        data["date_of_birth"] = data["date_of_birth"].isoformat()
        data["net_worth"] = str(data["net_worth"])
        return data


class UploadForm(forms.Form):
    file = forms.FileField()

    def __init__(self, *args, category, **kwargs):
        super().__init__(*args, **kwargs)
        self.category = category
        exts = sorted(storage.RULES[category]["exts"])
        self.fields["file"].widget.attrs["accept"] = ",".join(f".{e}" for e in exts)
        self.fields["file"].help_text = (
            f"Allowed: {', '.join(exts)}. Maximum {storage.RULES[category]['max'] // storage.MB} MB."
        )

    def clean_file(self):
        upload = self.cleaned_data["file"]
        try:
            storage.validate_file(self.category, storage.clean_filename(upload.name), upload.size)
        except storage.UploadRejected as exc:
            raise forms.ValidationError(str(exc)) from exc
        return upload


class LoanForm(forms.Form):
    PURPOSES = [
        ("daily", "Daily needs"),
        ("education", "Education"),
        ("business", "Small business"),
        ("medical", "Medical"),
        ("other", "Other"),
    ]

    amount = forms.IntegerField(
        label="Amount (IDR)", min_value=storage.LOAN_MIN, max_value=storage.LOAN_MAX, widget=forms.NumberInput(attrs={"step": 100000})
    )
    purpose = forms.ChoiceField(label="Purpose", choices=PURPOSES)
    pdf_versions = forms.MultipleChoiceField(
        label="PDF documents", required=False, widget=forms.CheckboxSelectMultiple,
    )
    signing_consent = forms.BooleanField(
        label="I confirm the accuracy of my declaration and authorize signing of the selected PDFs with my private key.",
        required=False,
    )
    create_missing_key = forms.BooleanField(
        label="Create my signing key if I do not have one", required=False,
    )
    password = forms.CharField(label="Vault password", required=False, strip=False, widget=forms.PasswordInput)

    def __init__(self, *args, pdfs, has_signing_key, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["pdf_versions"].choices = [
            (
                pdf.version_id,
                f"{pdf.filename} · v{pdf.ordinal} · {'Signed' if pdf.is_signed else 'No vault signature recorded'}",
            )
            for pdf in pdfs
        ]
        if has_signing_key:
            del self.fields["create_missing_key"]

    def clean(self):
        data = super().clean()
        if data.get("pdf_versions"):
            if not data.get("signing_consent"):
                self.add_error("signing_consent", "Authorize signing for the selected PDFs.")
            if not data.get("password"):
                self.add_error("password", "Enter your vault password to confirm.")
        return data
