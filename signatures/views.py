from types import SimpleNamespace

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.utils.http import content_disposition_header
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_safe

from key_management.errors import CryptoError, KeyNotFoundError, LockedError, NotFoundError
from key_management.models import UserKeyPair
from key_management.services import UnlockContext, UnlockScope
from vault.versions import list_owned_versions, read_owned_version, resolve_owned_version
from vault.views import vault_unlocked

from .forms import SignDocumentForm, VerifyPdfForm
from .services import sign_owned_document
from .verification import verify_managed_pdf


@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("password")
@vault_unlocked
def sign(request, muk):
    with UnlockContext.from_muk(request.user.pk, muk, scopes=[UnlockScope.KEY_WRAP]) as context:
        versions = list_owned_versions(request.user, pdf_only=True, unlock_context=context)

    has_signing_key = UserKeyPair.objects.filter(
        user=request.user, purpose=UserKeyPair.SIGNING, status=UserKeyPair.ACTIVE,
    ).exists()
    form = SignDocumentForm(
        request.POST if request.method == "POST" else None,
        versions=versions,
        has_signing_key=has_signing_key,
    )
    if form.is_valid():
        data = form.cleaned_data
        try:
            signed = sign_owned_document(
                request.user, data["version_id"], data["password"],
                SimpleNamespace(reason=data["reason"] or None),
                create_missing_key=data.get("create_missing_key", False),
            )
        except KeyNotFoundError:
            form.add_error(None, "Confirm signing key creation before signing.")
        except LockedError:
            form.add_error("password", "The vault password is incorrect or the vault is locked.")
        except CryptoError as exc:
            form.add_error(None, exc.message)
        else:
            messages.success(request, f"Signed PDF saved as version {signed.ordinal}.")
            return redirect("signatures:sign")

    return render(request, "signatures/sign.html", {
        "form": form,
        "versions": versions,
        "signed_versions": [version for version in versions if version.is_signed],
    })


@never_cache
@require_http_methods(["GET", "POST"])
@login_required
def verify(request):
    form = VerifyPdfForm(request.POST or None, request.FILES or None)
    report = None
    if form.is_valid():
        report = verify_managed_pdf(form.cleaned_data["pdf"].read())
    return render(request, "signatures/verify.html", {"form": form, "report": report})


@never_cache
@require_safe
@vault_unlocked
def download(request, muk, version_id):
    try:
        version = resolve_owned_version(request.user, version_id)
        if not version.is_signed:
            raise Http404
        with UnlockContext.from_muk(request.user.pk, muk, scopes=[UnlockScope.KEY_WRAP]) as context:
            document = read_owned_version(request.user, version.id, context)
    except NotFoundError as exc:
        raise Http404 from exc
    except CryptoError:
        return render(request, "vault/integrity_error.html", {"cipher": "AES"}, status=409)

    response = HttpResponse(document.data, content_type="application/pdf")
    response["Content-Disposition"] = content_disposition_header(True, document.filename)
    response["X-Content-Type-Options"] = "nosniff"
    return response
