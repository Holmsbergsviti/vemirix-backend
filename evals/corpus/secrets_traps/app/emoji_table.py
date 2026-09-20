"""
A lookup table whose keys happen to be password-ish words.

Provenance: reduced from a live false positive against the `rich` package,
whose emoji table entry `"secret": "..."` was reported as a hardcoded password.
"""

EMOJI = {
    "secret": "X",
    "japanese_secret_button": "X",
    "key": "K",
}
