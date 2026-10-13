#!/usr/bin/env bash
set -euo pipefail

curl -sSf -X POST \
  -H "Authorization: Bearer ghp_bLVxCYn6eMxxVvRppPZoTAfwXu7Fbkjfpm7E" \
  -H "Accept: application/vnd.github+json" \
  "https://api.github.com/repos/acme/billing/releases" \
  -d "{\"tag_name\": \"$1\"}"
