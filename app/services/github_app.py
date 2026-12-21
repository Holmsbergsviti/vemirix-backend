"""
GitHub App calls made as the App rather than as a user.

Signing in already goes through a GitHub App (user-to-server tokens, see
github_tokens.py). Pull request checks need the App's own identity as well:

- an App JWT (RS256, signed with the App's private key, ten minutes at most)
  to find which installation covers a repository and to mint tokens;
- an installation token (one hour) to clone the pull request and to create
  and update its check run. Check runs can only be written by an App.

Webhook deliveries are signed with the App's webhook secret
(`X-Hub-Signature-256`); `verify_signature` is the only thing that makes the
public webhook endpoint safe to expose.
"""
from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass

import httpx
import jwt

from app.core.config import settings
from app.core.errors import ValidationError
from app.core.logging import get_logger

logger = get_logger(__name__)

_GH_API = "https://api.github.com"
_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}

# GitHub caps one check-run request at 50 annotations.
ANNOTATIONS_PER_REQUEST = 50


def verify_signature(body: bytes, header: str | None) -> bool:
    """Whether `header` is the webhook secret's HMAC-SHA256 of `body`."""
    secret = settings.github_app_webhook_secret
    if not secret or not header or not header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header.removeprefix("sha256="))


def _private_key() -> str:
    key = settings.github_app_private_key.strip()
    # Railway and similar hosts flatten multi-line values; accept "\n" escapes.
    return key.replace("\\n", "\n") if "\\n" in key else key


def app_jwt(now: float | None = None) -> str:
    """A short-lived JWT that authenticates as the App itself."""
    now = int(now if now is not None else time.time())
    payload = {
        # Backdated a minute for clock drift, as GitHub recommends.
        "iat": now - 60,
        "exp": now + 9 * 60,
        "iss": settings.github_app_id,
    }
    return jwt.encode(payload, _private_key(), algorithm="RS256")


@dataclass
class _CachedToken:
    token: str
    expires_at: float


# Installation tokens last an hour; one per installation is reused until five
# minutes before it expires. Per process, which is all this needs.
_token_cache: dict[int, _CachedToken] = {}


def _raise(resp: httpx.Response, what: str) -> None:
    if resp.status_code >= 400:
        raise RuntimeError(f"GitHub {what} failed: HTTP {resp.status_code}")


class AppPermissionError(RuntimeError):
    """The App lacks a permission. The message is written for the user."""


class GitHubApp:
    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        if not settings.github_app_enabled:
            raise ValidationError("Pull request checks are not set up on this server.")
        self._client = client or httpx.AsyncClient(base_url=_GH_API, timeout=20.0)
        self._owns_client = client is None

    async def __aenter__(self) -> GitHubApp:
        return self

    async def __aexit__(self, *args: object) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _as_app(self) -> dict[str, str]:
        return {**_HEADERS, "Authorization": f"Bearer {app_jwt()}"}

    async def repo_installation(self, owner: str, repo: str) -> int | None:
        """The id of the installation that covers owner/repo, or None if none does."""
        resp = await self._client.get(f"/repos/{owner}/{repo}/installation", headers=self._as_app())
        if resp.status_code == 404:
            return None
        _raise(resp, "installation lookup")
        return int(resp.json()["id"])

    async def installation_token(self, installation_id: int) -> str:
        cached = _token_cache.get(installation_id)
        if cached and cached.expires_at - 300 > time.time():
            return cached.token
        resp = await self._client.post(
            f"/app/installations/{installation_id}/access_tokens", headers=self._as_app(),
        )
        _raise(resp, "installation token")
        data = resp.json()
        token = data["token"]
        # Trust our own clock with GitHub's one-hour lifetime rather than
        # parsing expires_at; renewing a little early costs nothing.
        _token_cache[installation_id] = _CachedToken(token, time.time() + 55 * 60)
        return token

    async def write_token(self, installation_id: int, repo_id: int) -> str:
        """
        A token that can push to and open pull requests on one repository only.

        Never cached: it is minted for one fix and dropped. Raises
        `AppPermissionError` when the App was not given those permissions, or
        the account that installed it has not accepted them yet.
        """
        resp = await self._client.post(
            f"/app/installations/{installation_id}/access_tokens", headers=self._as_app(),
            json={
                "repository_ids": [repo_id],
                "permissions": {"contents": "write", "pull_requests": "write"},
            },
        )
        if resp.status_code in (403, 422):
            raise AppPermissionError(
                "The Vemirix GitHub App may not write to this repository yet. It needs Contents and "
                "Pull requests set to read and write, accepted by the account that installed it."
            )
        _raise(resp, "write token")
        return resp.json()["token"]

    async def open_fix_pull_request(
        self, token: str, owner: str, repo: str, *, base: str, base_sha: str, branch: str,
        files: dict[str, tuple[str, str]], message: str, title: str, body: str,
    ) -> tuple[int, str]:
        """
        Commit `files` (path -> (git mode, content)) on top of `base_sha` to a
        new `branch`, open a pull request into `base`, return (number, url).

        Through the API rather than `git push`, so GitHub signs the commit as
        the App's.
        """
        headers = {**_HEADERS, "Authorization": f"token {token}"}
        root = f"/repos/{owner}/{repo}"

        async def call(method: str, path: str, what: str, body: dict | None = None) -> dict:
            resp = await self._client.request(method, f"{root}{path}", headers=headers, json=body)
            _raise(resp, what)
            return resp.json() if resp.content else {}

        base_commit = await call("GET", f"/git/commits/{base_sha}", "commit lookup")
        tree = await call("POST", "/git/trees", "tree create", {
            "base_tree": base_commit["tree"]["sha"],
            "tree": [
                {"path": path, "mode": mode, "type": "blob", "content": content}
                for path, (mode, content) in sorted(files.items())
            ],
        })
        commit = await call("POST", "/git/commits", "commit create", {
            "message": message, "tree": tree["sha"], "parents": [base_sha],
        })
        await call("POST", "/git/refs", "branch create", {
            "ref": f"refs/heads/{branch}", "sha": commit["sha"],
        })
        try:
            pr = await call("POST", "/pulls", "pull request create", {
                "title": title, "body": body, "head": branch, "base": base,
                "maintainer_can_modify": True,
            })
        except Exception:
            # Do not leave a branch nobody was told about.
            try:
                await call("DELETE", f"/git/refs/heads/{branch}", "branch delete")
            except Exception as e:  # noqa: BLE001
                logger.warning("Fix branch left behind", branch=branch, error=str(e))
            raise
        return int(pr["number"]), str(pr["html_url"])

    async def pull_request_is_open(
        self, installation_id: int, owner: str, repo: str, number: int
    ) -> bool:
        resp = await self._client.get(
            f"/repos/{owner}/{repo}/pulls/{number}",
            headers=await self._as_installation(installation_id),
        )
        if resp.status_code == 404:
            return False
        _raise(resp, "pull request lookup")
        return resp.json().get("state") == "open"

    async def _as_installation(self, installation_id: int) -> dict[str, str]:
        token = await self.installation_token(installation_id)
        return {**_HEADERS, "Authorization": f"token {token}"}

    async def create_check_run(
        self, installation_id: int, owner: str, repo: str, body: dict
    ) -> int:
        resp = await self._client.post(
            f"/repos/{owner}/{repo}/check-runs",
            headers=await self._as_installation(installation_id), json=body,
        )
        _raise(resp, "check run create")
        return int(resp.json()["id"])

    async def update_check_run(
        self, installation_id: int, owner: str, repo: str, check_run_id: int, body: dict
    ) -> None:
        resp = await self._client.patch(
            f"/repos/{owner}/{repo}/check-runs/{check_run_id}",
            headers=await self._as_installation(installation_id), json=body,
        )
        _raise(resp, "check run update")
