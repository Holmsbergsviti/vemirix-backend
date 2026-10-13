"""The same settings, written correctly."""
import os

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://localhost/billing")
