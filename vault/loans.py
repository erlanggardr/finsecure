import logging

from django.db import transaction
from django.views.decorators.debug import sensitive_variables

from signatures.services import sign_loan_documents

from . import storage

log = logging.getLogger(__name__)


@sensitive_variables("muk", "data")
def submit_loan(user, muk, data):
    """Submit the loan and any newly signed revisions as one database operation."""
    if not data["pdf_versions"]:
        return storage.store_loan(user, muk, data["amount"], data["purpose"])

    new_objects = []
    try:
        with transaction.atomic():
            storage.check_loan_submission(user, data["amount"])
            signed_ids = sign_loan_documents(
                user, data["pdf_versions"], data["password"],
                create_missing_key=data.get("create_missing_key", False), rollback_objects=new_objects,
            )
            loan = storage.store_loan(
                user, muk, data["amount"], data["purpose"], document_version_ids=signed_ids,
            )
            new_objects.append(loan)
        return loan
    except Exception:
        for obj in new_objects:
            try:
                storage._discard_files(obj)
            except OSError:
                log.exception("Could not remove rolled-back vault blobs for %s", obj.pk)
        raise
