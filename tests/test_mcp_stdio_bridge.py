"""The stdio bridge only sends the API key to https (or plain http on this machine)."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "mcp_stdio_bridge", Path(__file__).resolve().parents[1] / "scripts" / "mcp_stdio_bridge.py"
)
bridge = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bridge)


@pytest.mark.parametrize(("url", "ok"), [
    ("https://api.example.com/mcp", True),
    ("http://localhost:8000/mcp", True),
    ("http://127.0.0.1:8000/mcp", True),
    ("http://api.example.com/mcp", False),
    ("file:///etc/passwd", False),
    ("ftp://api.example.com/mcp", False),
    ("https:///mcp", False),
])
def test_url_ok(url, ok):
    assert bridge._url_ok(url) is ok
