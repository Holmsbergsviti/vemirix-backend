"""
AI usage metering service.

Purpose:
- Record AI call metadata (no prompts/code).
- Query usage summaries per workspace.
"""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import new_uuid
from app.models.ai_usage import AIUsageRecord


async def record_usage(
    db: AsyncSession,
    workspace_id: str,
    task_name: str,
    provider: str,
    model_profile: str,
    model_name: str,
    prompt_tokens: int,
    completion_tokens: int,
    user_id: str | None = None,
    scan_job_id: str | None = None,
) -> AIUsageRecord:
    record = AIUsageRecord(
        id=new_uuid(),
        workspace_id=workspace_id,
        user_id=user_id,
        scan_job_id=scan_job_id,
        provider=provider,
        model_profile=model_profile,
        model_name=model_name,
        task_name=task_name,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
    )
    db.add(record)
    return record


async def get_usage_summary(
    db: AsyncSession, workspace_id: str
) -> dict:
    result = await db.execute(
        select(
            AIUsageRecord.provider,
            AIUsageRecord.task_name,
            func.count(AIUsageRecord.id).label("calls"),
            func.sum(AIUsageRecord.prompt_tokens).label("prompt_tokens"),
            func.sum(AIUsageRecord.completion_tokens).label("completion_tokens"),
        )
        .where(AIUsageRecord.workspace_id == workspace_id)
        .group_by(AIUsageRecord.provider, AIUsageRecord.task_name)
    )
    rows = result.all()
    return {
        "workspace_id": workspace_id,
        "by_task": [
            {
                "provider": r.provider,
                "task_name": r.task_name,
                "calls": r.calls,
                "prompt_tokens": r.prompt_tokens or 0,
                "completion_tokens": r.completion_tokens or 0,
                "total_tokens": (r.prompt_tokens or 0) + (r.completion_tokens or 0),
            }
            for r in rows
        ],
        "total_calls": sum(r.calls for r in rows),
        "total_tokens": sum((r.prompt_tokens or 0) + (r.completion_tokens or 0) for r in rows),
    }
