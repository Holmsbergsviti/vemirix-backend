#!/usr/bin/env python3
"""
Vemirix MCP stdio bridge.

Purpose:
- For MCP clients that only launch local (stdio) servers, such as Claude
  Desktop's config file. Forwards each JSON-RPC line from stdin to the Vemirix
  MCP endpoint and writes the reply to stdout.

Standard library only, so it runs from a bare checkout or a single download:

    VEMIRIX_API_KEY=vmx_... VEMIRIX_MCP_URL=https://api.example.com/mcp \\
        python3 scripts/mcp_stdio_bridge.py

Clients that speak Streamable HTTP (Claude Code, Cursor, ...) should connect to
the URL directly instead; see docs/agents.md.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _url_ok(url: str) -> bool:
    """https anywhere, plain http only to this machine; never file: or other schemes."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        return bool(parts.hostname)
    return parts.scheme == "http" and parts.hostname in _LOCAL_HOSTS


def _post(url: str, key: str, line: str) -> str | None:
    req = urllib.request.Request(  # noqa: S310 -- scheme checked by _url_ok()
        url,
        data=line.encode(),
        method="POST",
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 -- scheme checked by _url_ok()
            body = resp.read().decode()
            return body or None
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:500]
        return _error_for(line, f"Vemirix returned HTTP {exc.code}: {detail}")
    except (urllib.error.URLError, TimeoutError) as exc:
        return _error_for(line, f"Could not reach Vemirix at {url}: {exc}")


def _error_for(line: str, message: str) -> str | None:
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        msg = {}
    if not isinstance(msg, dict) or "id" not in msg:
        return None  # a notification: nobody is waiting for an answer
    return json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32000, "message": message}})


def main() -> int:
    url = os.environ.get("VEMIRIX_MCP_URL", "").strip()
    key = os.environ.get("VEMIRIX_API_KEY", "").strip()
    if not url or not key:
        print("Set VEMIRIX_MCP_URL and VEMIRIX_API_KEY.", file=sys.stderr)
        return 2
    if not _url_ok(url):
        print(
            "VEMIRIX_MCP_URL must be an https:// URL (http:// only for localhost): "
            "the API key is sent with every request.",
            file=sys.stderr,
        )
        return 2
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        reply = _post(url, key, line)
        if reply:
            sys.stdout.write(reply.strip() + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
