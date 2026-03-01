"""
AI reasoning engine (Vemirix core differentiator).

Purpose:
- Takes normalized findings and produces:
  - deduped and grouped results
  - calibrated severities/confidence
  - prioritized fix plan
  - human-readable explanations
- This is the "security clarity" layer, not just scanning output.
"""