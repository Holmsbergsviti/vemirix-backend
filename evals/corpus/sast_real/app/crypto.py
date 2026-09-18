"""Weak cryptography and disabled transport verification."""
import hashlib

import requests


def digest(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def fetch(url: str):
    return requests.get(url, verify=False)
