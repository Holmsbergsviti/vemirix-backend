# Container image definition for Vemirix backend.
#
# Purpose:
# - Builds a reproducible runtime for the API/worker.
# - Used in dev (compose) and later in production deploys.

FROM python:3.12-slim

WORKDIR /app

# Copy pyproject if it exists (won't error if present)
COPY pyproject.toml /app/pyproject.toml

# Basic tools (optional but useful)
RUN pip install --upgrade pip

# Default command so container runs without requiring app code yet
CMD ["python", "-c", "print('Vemirix backend container is ready. Add app code later.')"]