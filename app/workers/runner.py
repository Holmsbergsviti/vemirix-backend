"""
Worker process entrypoint.

Purpose:
- Boots the worker runtime and starts consuming tasks from the queue.
- Separate from API so scanning doesn't block web requests.
"""