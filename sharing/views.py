from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.http import content_disposition_header
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_POST, require_safe

from key_management.models import UserKeyPair
from key_management.services import KeyPurpose, UnlockContext, UnlockScope, generate_user_keypair
from vault.versions import list_owned_versions
from vault.views import vault_unlocked

from . import selectors, services
from .errors import CryptoError, LockedError, NotFoundError
from .forms import ApproveShareForm, CreateSharingKeyForm, ImportEnvelopeForm, PasswordForm, ShareRequestForm
from .models import LoanOfficerAssignment, ShareGrant, ShareRequest
from .permissions import actor_is_authorized_officer_for_loan, is_lending_officer


def _attachment(data, content_type, filename):
    response = HttpResponse(data, content_type=content_type)
    response["Content-Disposition"] = content_disposition_header(True, filename)
    response["X-Content-Type-Options"] = "nosniff"
    return response


@never_cache
@require_safe
@login_required
def dashboard(request):
    actor = request.user
    if is_lending_officer(actor):
        assignments = LoanOfficerAssignment.objects.filter(
            officer=actor, is_active=True, borrower__is_active=True,
        ).select_related("borrower").order_by("loan_id")
        assignments = [
            assignment for assignment in assignments
            if actor_is_authorized_officer_for_loan(actor, assignment.loan_id, assignment.borrower_id)
        ]
        grants = [
            grant for grant in selectors.list_recipient_grants(actor, include_inactive=False)
            if actor_is_authorized_officer_for_loan(actor, grant.loan_id, grant.owner_id)
        ]
        has_key = UserKeyPair.objects.filter(user=actor, purpose=UserKeyPair.SHARING, status=UserKeyPair.ACTIVE).exists()
        return render(request, "sharing/officer.html", {
            "assignments": assignments,
            "requests": selectors.list_officer_requests(actor),
            "grants": grants,
            "key_form": None if has_key else CreateSharingKeyForm(),
        })

    requests = ShareRequest.objects.filter(borrower=actor).select_related("requester")
    return render(request, "sharing/borrower.html", {
        "requests": requests,
        "grants": selectors.list_owner_grants(actor),
    })


@never_cache
@require_POST
@sensitive_post_parameters("password")
@login_required
def create_sharing_key(request):
    if not is_lending_officer(request.user):
        raise Http404

    form = CreateSharingKeyForm(request.POST)
    if form.is_valid():
        try:
            with UnlockContext.from_password(
                request.user, form.cleaned_data["password"], scopes=[UnlockScope.KEY_MANAGE, UnlockScope.KEY_WRAP],
            ) as context:
                generate_user_keypair(request.user.pk, KeyPurpose.SHARING, context, rotate=False)
        except CryptoError as exc:
            messages.error(request, exc.message)
        else:
            messages.success(request, "Sharing key created.")
    else:
        messages.error(request, "Confirm sharing key creation and enter your vault password.")
    return redirect("sharing:dashboard")


@never_cache
@require_http_methods(["GET", "POST"])
@login_required
def request_documents(request, assignment_id):
    assignment = get_object_or_404(
        LoanOfficerAssignment.objects.select_related("borrower"),
        pk=assignment_id, officer=request.user, is_active=True, borrower__is_active=True,
    )
    if not actor_is_authorized_officer_for_loan(request.user, assignment.loan_id, assignment.borrower_id):
        raise Http404

    versions = selectors.list_requestable_versions_for_officer(request.user, assignment.borrower_id, assignment.loan_id)
    # The selector orders each document's versions by ascending ordinal.
    latest_by_document = {version.logical_document_id: version.version_id for version in versions}
    latest_ids = set(latest_by_document.values())
    has_history = len(versions) > len(latest_ids)
    show_history = has_history and request.GET.get("history") == "1"
    choices = [
        (
            version.version_id,
            f"{version.category_label} · v{version.ordinal} · {version.byte_length:,} bytes"
            f"{' · Signed' if version.is_signed else ''}"
            f"{' · Latest' if version.version_id in latest_ids else ' · Previous'} · {version.version_id[:8]}",
        )
        for version in versions
        if show_history or version.version_id in latest_ids
    ]
    form = ShareRequestForm(request.POST if request.method == "POST" else None, versions=choices)
    if form.is_valid():
        try:
            services.request_share(
                request.user, assignment.borrower_id, form.cleaned_data["items"],
                assignment.loan_id, form.cleaned_data["reason"],
            )
        except CryptoError as exc:
            form.add_error(None, exc.message)
        else:
            messages.success(request, "Document request sent to the borrower.")
            return redirect("sharing:dashboard")

    return render(request, "sharing/request.html", {
        "assignment": assignment, "form": form, "has_documents": bool(choices),
        "has_history": has_history, "show_history": show_history,
    })


@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("password")
@login_required
def review_request(request, request_id):
    share_request = get_object_or_404(
        ShareRequest.objects.select_related("requester"),
        pk=request_id, borrower=request.user,
    )
    details = selectors.get_request_for_actor(request.user, request_id)
    try:
        with UnlockContext.from_request(request, scopes=[UnlockScope.KEY_WRAP]) as context:
            owned_versions = list_owned_versions(request.user, unlock_context=context)
    except LockedError:
        owned_versions = []
    names = {version.version_id: version.filename for version in owned_versions}
    choices = [
        (
            item.version_id,
            f"{names.get(item.version_id) or item.category} · v{item.ordinal}"
            f"{' · Signed' if item.is_signed else ''} · {item.version_id[:8]}",
        )
        for item in details.items
    ]
    form = ApproveShareForm(
        request.POST if request.method == "POST" else None, versions=choices,
    )
    if request.method == "POST":
        try:
            if request.POST.get("decision") == "reject":
                services.decide_share(request.user, request_id, "REJECT", None, None, None)
                messages.success(request, "Document request rejected.")
                return redirect("sharing:dashboard")
            if form.is_valid():
                data = form.cleaned_data
                with UnlockContext.from_password(request.user, data["password"], scopes=[UnlockScope.KEY_WRAP]) as context:
                    grant = services.decide_share(
                        request.user, request_id, "APPROVE", data["items"],
                        timezone.now() + timedelta(days=data["days"]), context,
                    )
                messages.success(request, "Request approved. Export the encrypted key for the officer.")
                return redirect("sharing:export", grant_id=grant.grant_id)
        except CryptoError as exc:
            form.add_error(None, exc.message)

    return render(request, "sharing/review.html", {
        "share_request": share_request, "choices": choices, "form": form,
    })


@never_cache
@require_POST
@login_required
def cancel_request(request, request_id):
    get_object_or_404(ShareRequest, pk=request_id, requester=request.user)
    try:
        services.cancel_share_request(request.user, request_id)
    except CryptoError as exc:
        messages.error(request, exc.message)
    else:
        messages.success(request, "Document request cancelled.")
    return redirect("sharing:dashboard")


@never_cache
@require_POST
@login_required
def revoke_access(request, grant_id):
    get_object_or_404(ShareGrant, pk=grant_id, owner=request.user)
    try:
        services.revoke_share(request.user, grant_id)
    except CryptoError as exc:
        messages.error(request, exc.message)
    else:
        messages.success(request, "Access revoked. Previously downloaded copies remain with the recipient.")
    return redirect("sharing:dashboard")


@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("password")
@login_required
def export_key(request, grant_id):
    grant = get_object_or_404(ShareGrant.objects.select_related("recipient", "request"), pk=grant_id, owner=request.user)
    form = PasswordForm(request.POST if request.method == "POST" else None)
    if form.is_valid():
        try:
            with UnlockContext.from_password(
                request.user, form.cleaned_data["password"], scopes=[UnlockScope.KEY_WRAP],
            ) as context:
                envelope = services.export_envelope(request.user, grant_id, context)
        except CryptoError as exc:
            form.add_error(None, exc.message)
        else:
            return _attachment(envelope.to_json(), "application/json", f"finsecure-key-{grant_id}.json")

    return render(request, "sharing/export.html", {"grant": grant, "form": form})


@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("password")
@login_required
def import_key(request):
    if not is_lending_officer(request.user):
        raise Http404

    form = ImportEnvelopeForm(request.POST or None, request.FILES or None)
    if form.is_valid():
        try:
            with UnlockContext.from_password(request.user, form.cleaned_data["password"]) as context:
                services.import_envelope(request.user, form.cleaned_data["envelope"], context)
        except CryptoError as exc:
            form.add_error(None, exc.message)
        else:
            messages.success(request, "Encrypted key imported. Approved files are ready to download.")
            return redirect("sharing:dashboard")

    return render(request, "sharing/import.html", {"form": form})


@never_cache
@require_safe
@vault_unlocked
def download(request, muk, grant_id, item_id):
    try:
        with UnlockContext.from_muk(
            request.user.pk, muk, scopes=[UnlockScope.KEY_WRAP],
        ) as context:
            document = services.get_shared_document(request.user, grant_id, item_id, context)
    except NotFoundError as exc:
        raise Http404 from exc
    except CryptoError as exc:
        messages.error(request, exc.message)
        return redirect("sharing:dashboard")

    return _attachment(document.data, document.content_type, document.filename)
