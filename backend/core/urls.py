"""
URL configuration for core project.

La API de Hermes-IAM (django-ninja) se monta en la raíz: los endpoints
públicos son /login, /honeypot/admin-keys y /telemetry (ver iam/api.py).
"""

from django.contrib import admin
from django.urls import path

from iam.api import api

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', api.urls),
]
