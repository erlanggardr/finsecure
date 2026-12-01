from django.urls import path

from . import views

app_name = "signatures"

urlpatterns = [
    path("sign/", views.sign, name="sign"),
    path("verify/", views.verify, name="verify"),
    path("download/<uuid:version_id>/", views.download, name="download"),
]
