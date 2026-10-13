# ── Vemirix Backend — Production Dockerfile ───────────────────────────────────
#
# Single image, two run modes controlled by WORKER_MODE env var:
#   WORKER_MODE=false (default) → uvicorn API server
#   WORKER_MODE=true            → ARQ background worker
#
# Build:   docker build -t vemirix-backend .
# API:     docker run -e WORKER_MODE=false vemirix-backend
# Worker:  docker run -e WORKER_MODE=true  vemirix-backend

FROM python:3.12-slim AS base

# System dependencies for WeasyPrint (PDF) + git (repo cloning)
RUN apt-get update && apt-get install -y --no-install-recommends \
        # WeasyPrint rendering
        libpango-1.0-0 \
        libpangocairo-1.0-0 \
        libpangoft2-1.0-0 \
        libgdk-pixbuf-2.0-0 \
        libcairo2 \
        libffi8 \
        # WeasyPrint warns that this will be required by future versions, and
        # a report that stops rendering after an unrelated base-image bump is
        # an expensive way to find that out.
        libharfbuzz-subset0 \
        # Fonts for PDF
        fonts-liberation \
        fonts-dejavu-core \
        # Repo cloning
        git \
        # Build tools (needed for some Python packages)
        gcc \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Non-root user for security
RUN groupadd --gid 1001 vemirix && \
    useradd --uid 1001 --gid vemirix --shell /bin/bash --create-home vemirix

WORKDIR /app

# ── Dependencies layer (cached unless requirements.txt changes) ──────────────
# Installs the exact, hash-checked versions in requirements.txt rather than
# resolving pyproject.toml afresh, so two builds of the same commit get the
# same packages. Regenerate the lock with `make lock`.
FROM base AS deps

COPY requirements.txt ./
RUN pip install --upgrade pip --no-cache-dir && \
    pip install --no-cache-dir --require-hashes -r requirements.txt

# ── Final image ───────────────────────────────────────────────────────────────
FROM deps AS final

# Copy application source
COPY --chown=vemirix:vemirix . .

# The app itself; its dependencies are already installed from the lock.
RUN pip install --no-cache-dir --no-deps -e .

# Create clone sandbox dir with correct ownership
RUN mkdir -p /tmp/vemirix-clones && chown vemirix:vemirix /tmp/vemirix-clones

USER vemirix

EXPOSE 8000

# Entrypoint: switch between API and worker based on WORKER_MODE
ENV WORKER_MODE=false
COPY --chown=vemirix:vemirix docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

ENTRYPOINT ["/docker-entrypoint.sh"]