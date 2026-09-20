"""Deployment configuration."""
import os

# Real-format credentials committed to source. All four are genuine findings.
AWS_ACCESS_KEY_ID = "AKIA3QF7TVN2WXPLKM4D"
STRIPE_SECRET_KEY = "sk_live_9Kq3ZmT7wR2bXvN8sL5cH1dG"
GITHUB_TOKEN = "ghp_7Bn2QwE9rT4yU6iO1pA3sD5fG8hJ0kL2zX4c"

DATABASE_URL = os.environ["DATABASE_URL"]
