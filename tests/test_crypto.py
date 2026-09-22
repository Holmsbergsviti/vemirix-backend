"""
Encryption-at-rest tests.

The property that matters is not "encrypt() works" but **"a plaintext secret
cannot reach the database"** — including from code written later by someone who
has never opened app/core/crypto.py. That is why the encryption lives in the
column type, and why the test below goes through the ORM rather than calling
encrypt() directly.
"""
from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import text

from app.core import crypto
from app.core.crypto import EncryptionError, decrypt, encrypt, is_encrypted

TOKEN = "ghp_7Bn2QwE9rT4yU6iO1pA3sD5fG8hJ0kL2zX4c"


@pytest.fixture
def keys(monkeypatch):
    """Configure a throwaway keyring for one test."""
    generated = [Fernet.generate_key().decode()]
    monkeypatch.setattr(crypto.settings, "encryption_keys", generated, raising=False)
    crypto._keyring.cache_clear()
    yield generated
    crypto._keyring.cache_clear()


@pytest.fixture
def no_keys(monkeypatch):
    monkeypatch.setattr(crypto.settings, "encryption_keys", [], raising=False)
    crypto._keyring.cache_clear()
    yield
    crypto._keyring.cache_clear()


# ── Round trip ────────────────────────────────────────────────────────────────

def test_round_trip(keys):
    stored = encrypt(TOKEN)
    assert stored != TOKEN
    assert TOKEN not in stored
    assert is_encrypted(stored)
    assert decrypt(stored) == TOKEN


def test_ciphertext_differs_each_time(keys):
    """Fernet includes a random IV, so equal tokens must not look equal."""
    assert encrypt(TOKEN) != encrypt(TOKEN)


def test_tampering_is_detected(keys):
    stored = encrypt(TOKEN)
    tampered = stored[:-4] + ("AAAA" if not stored.endswith("AAAA") else "BBBB")
    with pytest.raises(EncryptionError):
        decrypt(tampered)


# ── Failing closed ────────────────────────────────────────────────────────────

def test_writing_without_a_key_raises_rather_than_storing_plaintext(no_keys):
    """
    The whole point. A silent fallback to plaintext is how the original bug
    would quietly come back on a misconfigured deployment.
    """
    with pytest.raises(EncryptionError):
        encrypt(TOKEN)


def test_legacy_plaintext_is_still_readable(no_keys):
    """A part-migrated database has to keep working during a deploy."""
    assert decrypt(TOKEN) == TOKEN


def test_reading_ciphertext_without_a_key_raises(keys, monkeypatch):
    stored = encrypt(TOKEN)
    monkeypatch.setattr(crypto.settings, "encryption_keys", [], raising=False)
    crypto._keyring.cache_clear()
    with pytest.raises(EncryptionError):
        decrypt(stored)


# ── Rotation ──────────────────────────────────────────────────────────────────

def test_a_rotated_key_still_reads_old_values(monkeypatch):
    old, new = Fernet.generate_key().decode(), Fernet.generate_key().decode()

    monkeypatch.setattr(crypto.settings, "encryption_keys", [old], raising=False)
    crypto._keyring.cache_clear()
    written_with_old = encrypt(TOKEN)

    # New key first, old key retained: the documented rotation procedure.
    monkeypatch.setattr(crypto.settings, "encryption_keys", [new, old], raising=False)
    crypto._keyring.cache_clear()
    assert decrypt(written_with_old) == TOKEN
    written_with_new = encrypt(TOKEN)

    # Dropping the old key breaks the old value -- which is why it is kept
    # until everything has been re-encrypted.
    monkeypatch.setattr(crypto.settings, "encryption_keys", [new], raising=False)
    crypto._keyring.cache_clear()
    assert decrypt(written_with_new) == TOKEN
    with pytest.raises(EncryptionError):
        decrypt(written_with_old)
    crypto._keyring.cache_clear()


# ── The property that actually matters ────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_token_saved_through_the_orm_is_ciphertext_in_the_database(db_session, keys):
    """
    Assign a plain token to the model, then read the raw column back with SQL.

    No call site calls encrypt(). That is the design: the column type does it,
    so a future endpoint that stores a token cannot forget.
    """
    from app.db.base import new_uuid
    from app.models.user import GitHubIdentity, User

    user = User(id=new_uuid(), email="a@example.com", display_name="A")
    db_session.add(user)
    await db_session.flush()

    identity = GitHubIdentity(
        id=new_uuid(), user_id=user.id, github_id="42",
        github_login="octocat", access_token=TOKEN, token_scope="repo",
    )
    db_session.add(identity)
    await db_session.commit()

    raw = (await db_session.execute(
        text("SELECT access_token FROM github_identities WHERE id = :i"), {"i": identity.id}
    )).scalar_one()
    assert raw != TOKEN
    assert TOKEN not in raw
    assert is_encrypted(raw)

    db_session.expunge_all()
    reloaded = await db_session.get(GitHubIdentity, identity.id)
    assert reloaded.access_token == TOKEN     # plain in Python, ciphertext on disk
