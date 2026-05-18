"""
Object storage service.

Purpose:
- Abstracts PDF storage: local disk in dev, S3/Cloudflare R2 in production.
- `upload_pdf(scan_id, pdf_bytes)` → returns a storage key (local path or S3 key)
- `get_pdf_download_url(key)` → returns a URL for download
    - local: the file path (served via FileResponse)
    - s3:    a presigned URL (short-lived, redirect to it)
"""
from __future__ import annotations

import asyncio
from functools import lru_cache
from pathlib import Path

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)


# ── Local backend ─────────────────────────────────────────────────────────────

def _local_upload(scan_id: str, pdf_bytes: bytes) -> str:
    pdf_dir = Path(settings.clone_base_dir) / "reports"
    pdf_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = pdf_dir / f"{scan_id}.pdf"
    pdf_path.write_bytes(pdf_bytes)
    logger.info("PDF saved locally", path=str(pdf_path))
    return str(pdf_path)


def _local_download_url(key: str) -> str:
    return key  # raw path; served by FileResponse in the endpoint


# ── S3 / R2 backend ───────────────────────────────────────────────────────────

@lru_cache(maxsize=1)
def _s3_client():
    """Lazily create a boto3 S3 client. Cached for the process lifetime."""
    import boto3

    kwargs: dict = {
        "aws_access_key_id": settings.s3_access_key_id,
        "aws_secret_access_key": settings.s3_secret_access_key,
        "region_name": settings.s3_region,
    }
    if settings.s3_endpoint_url:
        kwargs["endpoint_url"] = settings.s3_endpoint_url

    return boto3.client("s3", **kwargs)


def _s3_upload(scan_id: str, pdf_bytes: bytes) -> str:
    key = f"reports/{scan_id}.pdf"
    _s3_client().put_object(
        Bucket=settings.s3_bucket_name,
        Key=key,
        Body=pdf_bytes,
        ContentType="application/pdf",
    )
    logger.info("PDF uploaded to S3", bucket=settings.s3_bucket_name, key=key)
    return key


def _s3_presigned_url(key: str) -> str:
    return _s3_client().generate_presigned_url(
        "get_object",
        Params={"Bucket": settings.s3_bucket_name, "Key": key},
        ExpiresIn=settings.s3_presigned_url_expiry,
    )


# ── Public async API ──────────────────────────────────────────────────────────

async def upload_pdf(scan_id: str, pdf_bytes: bytes) -> str:
    """Upload PDF and return a storage key (path for local, S3 key for s3)."""
    loop = asyncio.get_event_loop()
    if settings.storage_backend == "s3":
        return await loop.run_in_executor(None, _s3_upload, scan_id, pdf_bytes)
    return await loop.run_in_executor(None, _local_upload, scan_id, pdf_bytes)


async def get_pdf_download_url(key: str) -> str:
    """Return a download URL. Presigned for S3; file path for local."""
    if settings.storage_backend == "s3":
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, _s3_presigned_url, key)
    return _local_download_url(key)


def is_s3_backend() -> bool:
    return settings.storage_backend == "s3"
