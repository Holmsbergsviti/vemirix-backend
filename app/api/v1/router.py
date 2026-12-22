"""
API v1 root router.

Purpose:
- Combines all v1 endpoints into a single router.
"""
from fastapi import APIRouter

from app.api.v1.endpoints.activity import router as activity_router
from app.api.v1.endpoints.agent import router as agent_router
from app.api.v1.endpoints.api_keys import router as api_keys_router
from app.api.v1.endpoints.auth import router as auth_router
from app.api.v1.endpoints.connect import router as connect_router
from app.api.v1.endpoints.domains import router as domains_router
from app.api.v1.endpoints.github import router as github_router
from app.api.v1.endpoints.invites import router as invites_router
from app.api.v1.endpoints.repos import router as repos_router
from app.api.v1.endpoints.scans import router as scans_router
from app.api.v1.endpoints.usage import router as usage_router
from app.api.v1.endpoints.users import router as users_router
from app.api.v1.endpoints.workspaces import router as workspaces_router

v1_router = APIRouter(prefix="/api/v1")

v1_router.include_router(auth_router)
v1_router.include_router(github_router)
v1_router.include_router(users_router)
v1_router.include_router(workspaces_router)
v1_router.include_router(invites_router)
v1_router.include_router(repos_router)
v1_router.include_router(domains_router)
v1_router.include_router(scans_router)
v1_router.include_router(usage_router)
v1_router.include_router(api_keys_router)
v1_router.include_router(agent_router)
v1_router.include_router(connect_router)
v1_router.include_router(activity_router)
