"""
Static analysis for languages Bandit cannot read.

Rule-based and dependency-free: each language gets a table of sinks (see
rules.py) and a light per-file notion of which values came from the request
(see context.py). It runs wherever the worker runs, needs no network and no
toolchain, and is scored by the same eval corpus as everything else.
"""
from app.scanners.polyglot.scanner import SUPPORTED_LANGUAGES, PolyglotSASTScanner

__all__ = ["SUPPORTED_LANGUAGES", "PolyglotSASTScanner"]
