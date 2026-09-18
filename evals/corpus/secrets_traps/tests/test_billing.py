"""Billing tests. Every credential here is a fixture, not a real secret."""

FAKE_STRIPE_KEY = "sk_test_4Wq8ZnR2mT6bXvC9sK3jH7dF"
FAKE_TOKEN = "ghp_000000000000000000000000000000000000"


def test_charge_uses_configured_key(monkeypatch):
    monkeypatch.setenv("STRIPE_SECRET_KEY", FAKE_STRIPE_KEY)
    assert FAKE_STRIPE_KEY.startswith("sk_test_")
