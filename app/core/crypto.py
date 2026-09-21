"""
Encryption for secrets held at rest.

Purpose:
- Encrypts the GitHub OAuth tokens Vemirix stores on a user's behalf.
- Makes storing one in plaintext something you have to do on purpose.

## Why

A GitHub OAuth token with `repo` scope is read access to every private
repository the user connected. Vemirix held those as plaintext `Text` columns,
so a database dump -- a stolen backup, a misconfigured replica, an SQL
injection in some future endpoint -- was every customer's source code. For a
product whose entire job is telling people not to leave credentials lying
around, that is not a defensible position.

## How

`EncryptedText` is a SQLAlchemy type, not a helper function, and that is the
important part. Encryption happens in the column definition, so a call site
cannot forget to encrypt: `identity.access_token = token` writes ciphertext
whether or not the author of that line knew this module existed. The reason
this class of bug keeps coming back is that it relies on everybody remembering.

Fernet (AES-128-CBC with an HMAC-SHA256 authentication tag) via `MultiFernet`,
which is what gives key rotation: the first key in `ENCRYPTION_KEYS` encrypts,
and every key is tried when decrypting. To rotate, prepend a new key and keep
the old one until the re-encryption task has run.

This is not envelope encryption with a KMS -- there is no key management
service in the deployment. The key lives in the host's environment alongside
the database credentials, so it protects against a leaked dump, not against an
attacker who already has the running process. That is the realistic threat here
and the limitation is written down rather than implied. Moving to KMS later
means changing `_keyring()` and nothing else.

## Storage format

    enc:v1:<urlsafe-base64 fernet token>

The prefix exists so encrypted and legacy plaintext values can be told apart
during a rollout, when an old worker and a new API may both be writing. Reads
accept either; writes always encrypt.
"""
from __future__ import annotations

from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from sqlalchemy import Text
from sqlalchemy.types import TypeDecorator

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)

PREFIX = "enc:v1:"

# The key-generation command quoted in the errors below deliberately uses only
# the standard library:
#
#     python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
#
# That is exactly what Fernet.generate_key() does -- read its source -- and it
# works on a machine that does not have `cryptography` installed, which is the
# machine someone reads this message on. Telling an operator to import the
# library they are trying to configure is an instruction that fails when it is
# needed most.


class EncryptionError(RuntimeError):
    """
    A stored secret could not be encrypted or decrypted.

    One exception for a missing key, an invalid key and a value that fails its
    authentication tag, because the caller's response to all three is the same:
    stop, and do not fall back to plaintext. The message says which it was.
    """


@lru_cache(maxsize=1)
def _keyring() -> MultiFernet | None:
    """
    The configured keys, primary first, or None if none are set.

    Returns None rather than raising: an unconfigured instance must still be
    able to start and serve everything that does not touch a stored secret.
    Writing one fails loudly at the point of the write.
    """
    keys = [k.strip() for k in (settings.encryption_keys or []) if k.strip()]
    if not keys:
        return None
    try:
        return MultiFernet([Fernet(k.encode()) for k in keys])
    except (ValueError, TypeError) as exc:
        raise EncryptionError(
            "ENCRYPTION_KEYS is set but is not a valid Fernet key list. Each key must be "
            "32 url-safe base64-encoded bytes. Generate one with: "
            'python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"'
        ) from exc


def is_configured() -> bool:
    return _keyring() is not None


def is_encrypted(value: str | None) -> bool:
    return bool(value) and value.startswith(PREFIX)


def encrypt(plaintext: str) -> str:
    """
    Encrypt a secret for storage.

    Fails closed. If no key is configured this raises rather than falling back
    to plaintext, because a silent fallback is how the original problem would
    quietly come back.
    """
    ring = _keyring()
    if ring is None:
        raise EncryptionError(
            "Refusing to store a secret in plaintext: ENCRYPTION_KEYS is not set. "
            "Generate a key and set it in the environment: "
            'python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"'
        )
    return PREFIX + ring.encrypt(plaintext.encode()).decode()


def decrypt(stored: str) -> str:
    """
    Read a stored secret, accepting values written before encryption existed.

    A value with no prefix is returned as-is and logged. That keeps a
    part-migrated database readable during a deploy; the migration that
    encrypts existing rows is what makes it stop happening.
    """
    if not is_encrypted(stored):
        logger.warning("Read a secret stored in plaintext; run the re-encryption migration")
        return stored

    ring = _keyring()
    if ring is None:
        raise EncryptionError(
            "A stored secret is encrypted but ENCRYPTION_KEYS is not set. The key that "
            "wrote it is required to read it."
        )
    try:
        return ring.decrypt(stored[len(PREFIX):].encode()).decode()
    except InvalidToken as exc:
        raise EncryptionError(
            "A stored secret could not be decrypted with any configured key. If a key was "
            "rotated, keep the previous one in ENCRYPTION_KEYS until every row is re-encrypted."
        ) from exc


class EncryptedText(TypeDecorator):
    """
    A Text column whose value is encrypted in the database and plain in Python.

    Use this for anything secret. The point of doing it at the column is that
    every read and write goes through it, including ones written later by
    someone who has not read this file.
    """

    impl = Text
    cache_ok = True

    def process_bind_param(self, value: str | None, dialect) -> str | None:
        if value is None:
            return None
        # Already-encrypted input is passed through so a re-encryption task can
        # write a value it has just read without double-wrapping it.
        return value if is_encrypted(value) else encrypt(value)

    def process_result_value(self, value: str | None, dialect) -> str | None:
        return None if value is None else decrypt(value)
