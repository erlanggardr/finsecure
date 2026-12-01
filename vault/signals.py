from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.db import transaction
from django.db.models.signals import post_delete, post_save
from django.dispatch import receiver

from .keyring import keyring
from .models import DocumentVersion, StoredObject


@receiver(user_logged_in)
def store_unlocked_key(sender, request, user, **kwargs):
    muk = getattr(request, "_vault_muk", None)
    if muk is None:
        return
    del request._vault_muk
    if not request.session.session_key:
        request.session.save()
    keyring.put(request.session.session_key, muk)


@receiver(user_logged_out)
def forget_key(sender, request, user, **kwargs):
    if request is not None and request.session.session_key:
        keyring.drop(request.session.session_key)


@receiver(post_delete, sender=StoredObject)
def remove_blob_files(sender, instance, using, **kwargs):
    # Clean up direct and cascading deletes after the database commits.
    for cipher in ("aes", "des", "rc4"):
        field = getattr(instance, f"{cipher}_file")
        if field:
            transaction.on_commit(
                lambda storage=field.storage, name=field.name: storage.delete(name),
                using=using,
                robust=True,
            )


@receiver(post_save, sender=StoredObject)
def create_initial_document_version(sender, instance, created, **kwargs):
    if not created or getattr(instance, "_skip_auto_version", False):
        return
    DocumentVersion.objects.get_or_create(
        stored_object=instance,
        defaults={
            "logical_document_id": instance.id,
            "owner_id": instance.owner_id,
            "category": instance.category,
            "ordinal": 1,
            "byte_length": instance.plain_size,
            "is_signed": False,
        },
    )
