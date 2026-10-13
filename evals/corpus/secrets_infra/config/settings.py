"""Django settings for the billing service."""
import os

SECRET_KEY = "django-insecure--lJbd_w8Z946wYqqAGBa8HWYwMuiaVLsVT4qC4_r&4xjW8kaSg"

DEBUG = False
ALLOWED_HOSTS = ["billing.acme.io"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "billing",
    }
}
