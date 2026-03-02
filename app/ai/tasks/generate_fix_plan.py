"""
AI task: Generate prioritized fix plan.

Purpose:
- Given a set of prioritized findings (post-dedup), produce an ordered plan:
  - Step 1..N with rationale
  - estimated effort (rough: S/M/L)
  - verification checklist per step

Why it matters:
- The fix plan is a key Vemirix differentiator ("clarity over noise").
- Converts a scary list of findings into an executable roadmap for dev teams.

Safety:
- No exploit steps. Focus on safe remediation sequence.
"""