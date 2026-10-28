"""
GitHub service.

Purpose:
- GitHub OAuth code exchange.
- GitHub API calls: user info, repo listing, repo metadata.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import httpx

from app.core.config import settings
from app.core.errors import GitHubAuthError, UnauthorizedError
from app.core.logging import get_logger

logger = get_logger(__name__)

_GH_API = "https://api.github.com"
_GH_OAUTH = "https://github.com/login/oauth"


@dataclass(frozen=True)
class GitHubGrant:
    """What GitHub hands back for a code or a refresh token."""

    access_token: str
    scope: str
    # Both None for a token that does not expire (classic OAuth app).
    refresh_token: str | None = None
    expires_at: datetime | None = None

    @classmethod
    def from_response(cls, data: dict) -> GitHubGrant:
        expires_in = data.get("expires_in")
        return cls(
            access_token=data["access_token"],
            scope=data.get("scope", ""),
            refresh_token=data.get("refresh_token") or None,
            expires_at=(
                datetime.now(UTC) + timedelta(seconds=int(expires_in)) if expires_in else None
            ),
        )


def _raise_for_status(resp: httpx.Response) -> None:
    """`raise_for_status`, except a dead GitHub token becomes a typed error.

    Without this a revoked or expired token surfaced as an unhandled
    HTTPStatusError, i.e. a bare 500, and the dashboard could only guess why.
    """
    if resp.status_code == 401:
        raise GitHubAuthError(
            "Your GitHub authorization has expired or was revoked. "
            "Sign in with GitHub again to reconnect it."
        )
    resp.raise_for_status()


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

    async def _token_request(self, form: dict[str, str]) -> dict:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                f"{_GH_OAUTH}/access_token",
                data={
                    "client_id": settings.github_client_id,
                    "client_secret": settings.github_client_secret,
                    **form,
                },
                headers={"Accept": "application/json"},
                timeout=15.0,
            )
        return resp.json()

    async def exchange_code(self, code: str) -> GitHubGrant:
        """Exchange an OAuth code for a grant."""
        data = await self._token_request(
            {"code": code, "redirect_uri": settings.github_redirect_uri}
        )
        if "error" in data:
            raise UnauthorizedError(f"GitHub OAuth error: {data.get('error_description', data['error'])}")
        return GitHubGrant.from_response(data)

    async def refresh_grant(self, refresh_token: str) -> GitHubGrant:
        """Trade a refresh token for a new grant. GitHub rotates the refresh token too."""
        data = await self._token_request(
            {"grant_type": "refresh_token", "refresh_token": refresh_token}
        )
        if "error" in data or "access_token" not in data:
            raise GitHubAuthError(
                "Your GitHub authorization has expired. Sign in with GitHub again to reconnect it."
            )
        return GitHubGrant.from_response(data)

    async def get_authenticated_user(self, access_token: str) -> dict:
        resp = await self._client.get(
            "/user", headers={"Authorization": f"Bearer {access_token}"}
        )
        _raise_for_status(resp)
        return resp.json()

    async def list_repos(self, access_token: str, page: int = 1, per_page: int = 50) -> list[dict]:
        """List repos accessible to the authenticated user."""
        resp = await self._client.get(
            "/user/repos",
            params={"per_page": per_page, "page": page, "sort": "updated", "affiliation": "owner,collaborator"},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        _raise_for_status(resp)
        return resp.json()

    async def get_repo(self, access_token: str, owner: str, repo: str) -> dict:
        resp = await self._client.get(
            f"/repos/{owner}/{repo}",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        _raise_for_status(resp)
        return resp.json()

    async def get_repo_by_id(self, access_token: str, repo_id: int) -> dict | None:
        """
        The repository as this token sees it, by GitHub's numeric id, or None
        if the token cannot see it (GitHub answers 404 for both "no such repo"
        and "not yours", so the two cannot and need not be told apart).
        """
        resp = await self._client.get(
            f"/repositories/{int(repo_id)}",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if resp.status_code in (403, 404):
            return None
        _raise_for_status(resp)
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
            _raise_for_status(resp)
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
        _raise_for_status(resp)
        return True

    @staticmethod
    def clone_url(owner: str, repo: str) -> str:
        """
        The repository's HTTPS clone URL, with no credentials in it.

        The token used to be embedded here. That put it in the `git clone`
        argv (readable by anything that can list processes), in the cloned
        checkout's .git/config (which the triage agent reads from), and in
        git's error output, which is stored on a failed scan and shown to
        every member of the workspace. The worker passes it to git as an HTTP
        header through the environment instead; see `tasks._git_env`.
        """
        return f"https://github.com/{owner}/{repo}.git"

    async def __aenter__(self) -> GitHubService:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self._client.aclose()
