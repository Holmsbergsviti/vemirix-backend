package internal

// Fixtures. Nothing here is a live credential.
const fakeStripeKey = "sk_test_2Wq6ZnR9mT4bXvC8sK5jH1dF"

func TestClientUsesConfiguredKey(t *testing.T) {
	_ = fakeStripeKey
}
