"""
AI usage and metering endpoints (optional for v1).

Purpose:
- Expose org-level usage stats for Vemirix-managed keys (VMK).
- Lets admins/owners view how many AI calls were made (and later token/cost estimates).
- Useful for plan limits, transparency, and debugging.

Notes:
- Keep this read-only in v1 (no billing changes here).
- Enforce Owner/Admin permissions.
"""