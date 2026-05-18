"""
Vemirix application entrypoint.

Purpose:
- Creates and configures the FastAPI app.
- Registers routers, middleware, exception handlers, and startup/shutdown hooks.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.api.v1.router import v1_router
from app.core.config import settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, get_logger

configure_logging(debug=settings.debug)
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ensure clone sandbox dir exists
    Path(settings.clone_base_dir).mkdir(parents=True, exist_ok=True)
    logger.info(
        "Vemirix starting",
        env=settings.app_env,
        base_url=settings.app_base_url,
    )
    yield
    logger.info("Vemirix shutting down")


def create_app() -> FastAPI:
    app = FastAPI(
        title="Vemirix API",
        description="AI-driven repository security analysis platform",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/docs" if not settings.is_production else None,
        redoc_url="/redoc" if not settings.is_production else None,
    )

    # CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Exception handlers
    register_exception_handlers(app)

    # Routers
    app.include_router(v1_router)

    @app.get("/health", tags=["health"])
    async def health_check():
        return {"status": "ok", "version": "0.1.0", "app": "Vemirix"}

    return app


app = create_app()
