from django.urls import path

from . import views

app_name = "sharing"

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("keys/create/", views.create_sharing_key, name="create_sharing_key"),
    path("keys/import/", views.import_key, name="import"),
    path("requests/new/<uuid:assignment_id>/", views.request_documents, name="request"),
    path("requests/<uuid:request_id>/cancel/", views.cancel_request, name="cancel"),
    path("grants/<uuid:grant_id>/revoke/", views.revoke_access, name="revoke"),
    path("requests/<uuid:request_id>/", views.review_request, name="review"),
    path("keys/export/<uuid:grant_id>/", views.export_key, name="export"),
    path("download/<uuid:grant_id>/<uuid:item_id>/", views.download, name="download"),
]
