"""
Scan orchestration service.

Purpose:
- Creates scan jobs and enqueues them for worker execution.
- Defines scan lifecycle and coordinates scanners → normalization → AI → report.
"""