"""
AI task: Explain a security finding.

Purpose:
- Turns a normalized finding + minimal code context into a clear explanation:
  - what the issue is
  - why it matters (impact)
  - where it happens (location)
  - how to fix it safely
  - how to verify the fix

Output:
- Must be developer-friendly, actionable, and non-alarmist.
- Avoid exploit instructions; focus on remediation and prevention.
"""