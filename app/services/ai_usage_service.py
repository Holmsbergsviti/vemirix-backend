"""
AI usage metering model (VMK).

Purpose:
- Records each AI call made by the system for an organization.
- Enables plan enforcement, cost tracking, and auditability.

Typical fields:
- org_id / workspace_id (who paid)
- user_id (who triggered it)
- scan_job_id (which scan it belonged to)
- provider (openai/anthropic)
- model_profile (fast/balanced/best)
- task_name (explain_finding, exec_summary, fix_plan, etc.)
- request/response size estimates (optional)
- timestamps

Security:
- Do NOT store raw prompts or full code snippets here.
- Store only metadata + safe aggregates to protect user privacy.
"""