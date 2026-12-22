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

from app.api.v1.router import v1_router
from app.core.config import settings
from app.core.crypto import is_configured
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.mcp.oauth import router as mcp_oauth_router
from app.mcp.server import router as mcp_router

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
        encryption="configured" if is_configured() else "NOT CONFIGURED",
    )
    if not is_configured():
        # Not fatal: everything that does not touch a stored secret still
        # works, and taking the API down on a config gap is its own outage.
        # But GitHub sign-in will fail, so say so once, loudly, at the only
        # moment anyone is reading the logs.
        logger.error(
            "ENCRYPTION_KEYS is not set. GitHub sign-in will fail rather than store a "
            "token in plaintext. Generate a key with: "
            'python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"'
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
        # The schema lists every route; production does not publish it.
        openapi_url="/openapi.json" if not settings.is_production else None,
    )

    # CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        # Read by the browser app on downloads (the activity export).
        expose_headers=["Content-Disposition", "X-Vemirix-Truncated"],
    )

    @app.middleware("http")
    async def security_headers(request, call_next):
        # A JSON API has nothing to frame, sniff or refer; say so, so a
        # browser never treats a response as anything else.
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if settings.is_production:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    # Exception handlers
    register_exception_handlers(app)

    # Routers
    app.include_router(v1_router)
    # MCP server for AI agents (API-key auth). See app/mcp/server.py.
    app.include_router(mcp_router)
    # OAuth for MCP clients (connectors). See app/mcp/oauth.py.
    app.include_router(mcp_oauth_router)

    @app.get("/health", tags=["health"])
    async def health_check():
        return {"status": "ok", "version": "0.1.0", "app": "Vemirix"}

    return app


app = create_app()
