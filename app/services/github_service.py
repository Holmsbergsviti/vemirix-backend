"""
GitHub service.

Purpose:
- GitHub OAuth code exchange.
- GitHub API calls: user info, repo listing, repo metadata.
"""
from __future__ import annotations

from urllib.parse import quote

import httpx

from app.core.config import settings
from app.core.errors import UnauthorizedError
from app.core.logging import get_logger

logger = get_logger(__name__)

_GH_API = "https://api.github.com"
_GH_OAUTH = "https://github.com/login/oauth"


class GitHubService:
    def __init__(self) -> None:
        self._client = httpx.AsyncClient(
            base_url=_GH_API,
            timeout=15.0,
            headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
        )

    async def get_oauth_url(self, state: str) -> str:
        params = {
            "client_id": settings.github_client_id,
            "redirect_uri": settings.github_redirect_uri,
            "scope": "read:user,user:email,repo",
            "state": state,
        }
        query = "&".join(f"{k}={v}" for k, v in params.items())
        return f"{_GH_OAUTH}/authorize?{query}"

    async def exchange_code(self, code: str) -> tuple[str, str]:
        """Exchange OAuth code for (access_token, scope)."""
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                f"{_GH_OAUTH}/access_token",
                data={
                    "client_id": settings.github_client_id,
                    "client_secret": settings.github_client_secret,
                    "code": code,
                    "redirect_uri": settings.github_redirect_uri,
                },
                headers={"Accept": "application/json"},
                timeout=15.0,
            )
        data = resp.json()
        if "error" in data:
            raise UnauthorizedError(f"GitHub OAuth error: {data.get('error_description', data['error'])}")
        return data["access_token"], data.get("scope", "")

    async def get_authenticated_user(self, access_token: str) -> dict:
        resp = await self._client.get(
            "/user", headers={"Authorization": f"Bearer {access_token}"}
        )
        resp.raise_for_status()
        return resp.json()

    async def list_repos(self, access_token: str, page: int = 1, per_page: int = 50) -> list[dict]:
        """List repos accessible to the authenticated user."""
        resp = await self._client.get(
            "/user/repos",
            params={"per_page": per_page, "page": page, "sort": "updated", "affiliation": "owner,collaborator"},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        resp.raise_for_status()
        return resp.json()

    async def get_repo(self, access_token: str, owner: str, repo: str) -> dict:
        resp = await self._client.get(
            f"/repos/{owner}/{repo}",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        resp.raise_for_status()
        return resp.json()

    async def list_branches(
        self, access_token: str, owner: str, repo: str, max_pages: int = 3
    ) -> list[dict]:
        """Branches of a repository, up to `max_pages` pages of 100."""
        branches: list[dict] = []
        for page in range(1, max_pages + 1):
            resp = await self._client.get(
                f"/repos/{owner}/{repo}/branches",
                params={"per_page": 100, "page": page},
                headers={"Authorization": f"Bearer {access_token}"},
            )
            resp.raise_for_status()
            batch = resp.json()
            branches.extend(batch)
            if len(batch) < 100:
                break
        return branches

    async def branch_exists(self, access_token: str, owner: str, repo: str, branch: str) -> bool:
        """True if the branch exists. Raises on anything but a clear yes or no."""
        resp = await self._client.get(
            f"/repos/{owner}/{repo}/branches/{quote(branch, safe='')}",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if resp.status_code == 404:
            return False
        resp.raise_for_status()
        return True

    async def get_clone_url(self, access_token: str, owner: str, repo: str) -> str:
        """Returns an authenticated HTTPS clone URL."""
        return f"https://x-access-token:{access_token}@github.com/{owner}/{repo}.git"

    async def __aenter__(self) -> GitHubService:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self._client.aclose()
