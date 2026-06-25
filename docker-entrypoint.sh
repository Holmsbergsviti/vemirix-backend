#!/bin/sh
set -e

if [ "${WORKER_MODE}" = "true" ]; then
    echo "[vemirix] Starting ARQ worker..."
    exec arq app.workers.runner.WorkerSettings
else
    echo "[vemirix] Running database migrations..."
    alembic upgrade head
    echo "[vemirix] Starting API server on port ${PORT:-8000}..."
    exec uvicorn app.main:app \
        --host 0.0.0.0 \
        --port "${PORT:-8000}" \
        --workers "${WEB_CONCURRENCY:-2}" \
        --log-level "${LOG_LEVEL:-info}"
fi
