from django.contrib import admin

from .models import UserKeyPair


@admin.register(UserKeyPair)
class UserKeyPairAdmin(admin.ModelAdmin):
    list_display = (
        "key_id",
        "user",
        "purpose",
        "key_algorithm",
        "public_fingerprint",
        "status",
        "created_at",
        "retired_at",
    )
    list_filter = ("purpose", "status", "key_algorithm")
    search_fields = ("key_id", "public_fingerprint", "user__username")
    exclude = ("encrypted_private_key", "wrap_nonce")
    readonly_fields = (
        "key_id",
        "user",
        "purpose",
        "key_algorithm",
        "public_key_pem",
        "public_fingerprint",
        "wrap_version",
        "wrap_algorithm",
        "status",
        "created_at",
        "retired_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
