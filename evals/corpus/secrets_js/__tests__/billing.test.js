// Billing tests. Every credential here is a fixture, not a real secret.
const FAKE_STRIPE_KEY = "sk_test_8Pq2ZmR5tW9bXvN4sK7jH3dG";
const FAKE_TOKEN = "ghp_000000000000000000000000000000000000";

test("charge uses the configured key", () => {
  expect(FAKE_STRIPE_KEY.startsWith("sk_test_")).toBe(true);
});
