#!/usr/bin/env python
"""
Seed the development database with test data.

Usage:
    python scripts/dev_seed.py

Creates:
- A test user (dev@vemirix.io / DevPassword1!)
- A personal workspace
- A repo attached to the workspace
- A completed scan job with sample findings
"""
import asyncio
import sys
from datetime import UTC
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))


async def seed():
    from dotenv import load_dotenv
    load_dotenv()

    import json
    from datetime import datetime

    from sqlalchemy.ext.asyncio import AsyncSession

    from app.core.security import hash_password
    from app.db.base import Base, new_uuid
    from app.db.session import engine
    from app.models.finding import Finding
    from app.models.repo import Repo
    from app.models.scan_job import ScanJob
    from app.models.user import PasswordIdentity, User
    from app.models.workspace import Workspace, WorkspaceMember

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSession(engine, expire_on_commit=False) as session:
        # User
        user_id = new_uuid()
        user = User(
            id=user_id,
            email="dev@vemirix.io",
            display_name="Dev User",
            is_active=True,
        )
        session.add(user)
        await session.flush()

        pwd = PasswordIdentity(user_id=user_id, hashed_password=hash_password("DevPassword1!"))
        session.add(pwd)

        # Workspace
        ws_id = new_uuid()
        ws = Workspace(id=ws_id, name="Dev Workspace", slug="dev-workspace", type="personal")
        session.add(ws)
        member = WorkspaceMember(workspace_id=ws_id, user_id=user_id, role="owner")
        session.add(member)
        await session.flush()

        # Repo
        repo_id = new_uuid()
        repo = Repo(
            id=repo_id,
            workspace_id=ws_id,
            github_repo_id=12345678,
            full_name="octocat/hello-world",
            owner="octocat",
            name="hello-world",
            is_private=False,
            default_branch="main",
            description="Sample Python repository for testing",
        )
        session.add(repo)
        await session.flush()

        # Scan Job
        scan_id = new_uuid()
        now = datetime.now(UTC)
        exec_summary = {
            "overview": "This repository has several moderate security issues. A hardcoded API key was found in the configuration, and a vulnerable dependency was detected. Immediate remediation is recommended.",
            "top_risks": [
                "Hardcoded API key in config.py (Critical)",
                "Vulnerable dependency: requests 2.20.0 (CVE-2023-32681) (High)",
                "SQL injection pattern in db.py:45 (Medium)",
            ],
            "immediate_actions": [
                "Rotate the exposed API key immediately.",
                "Upgrade requests to >=2.31.0.",
            ],
        }
        fix_plan = {
            "summary": "Address critical secrets exposure first, then vulnerable dependencies.",
            "steps": [
                {
                    "order": 1,
                    "title": "Rotate Exposed API Key",
                    "action": "Invalidate the hardcoded key in config.py and replace with an environment variable.",
                    "verification": "Confirm the key is revoked and the application starts using the env var.",
                    "priority": "immediate",
                },
                {
                    "order": 2,
                    "title": "Upgrade requests library",
                    "action": "Run: pip install --upgrade requests>=2.31.0 and update requirements.txt.",
                    "verification": "pip show requests shows >= 2.31.0.",
                    "priority": "immediate",
                },
                {
                    "order": 3,
                    "title": "Parameterize SQL queries",
                    "action": "Replace string-formatted SQL in db.py:45 with parameterized queries.",
                    "verification": "Manual code review and run bandit; no B608 findings.",
                    "priority": "short_term",
                },
            ],
        }
        job = ScanJob(
            id=scan_id,
            repo_id=repo_id,
            triggered_by=user_id,
            status="succeeded",
            mode="standard",
            risk_score=62,
            findings_count=3,
            critical_count=1,
            high_count=1,
            medium_count=1,
            low_count=0,
            commit_hash="abc1234def567890",
            branch="main",
            started_at=now,
            finished_at=now,
            executive_summary=json.dumps(exec_summary),
            fix_plan=json.dumps(fix_plan),
        )
        session.add(job)
        await session.flush()

        # Findings
        findings = [
            Finding(
                id=new_uuid(), scan_job_id=scan_id,
                category="secrets", severity="critical", confidence=0.97,
                title="Hardcoded API Key Detected",
                description="A hardcoded API key was found directly in the source file. This exposes the credential to anyone with read access to the repository.",
                file_path="config.py", line_start=12,
                evidence="[REDACTED - secrets evidence masked]",
                remediation="Move the API key to an environment variable and remove it from source control. Rotate the key immediately.",
                fingerprint="a1b2c3d4e5f60001",
            ),
            Finding(
                id=new_uuid(), scan_job_id=scan_id,
                category="dependencies", severity="high", confidence=0.99,
                title="CVE-2023-32681: requests HTTP header injection",
                description="requests 2.20.0 is vulnerable to HTTP header injection via crafted URL inputs.",
                file_path="requirements.txt", line_start=3,
                evidence="requests==2.20.0",
                cve_id="CVE-2023-32681",
                cvss_score=6.1,
                remediation="Upgrade requests to >= 2.31.0.",
                fingerprint="b1b2c3d4e5f60002",
            ),
            Finding(
                id=new_uuid(), scan_job_id=scan_id,
                category="sast", severity="medium", confidence=0.75,
                title="Possible SQL Injection (B608)",
                description="String formatting used to construct a SQL query. This may be vulnerable to SQL injection if user input flows into the formatted value.",
                file_path="db.py", line_start=45,
                evidence='query = "SELECT * FROM users WHERE id = %s" % user_id',
                remediation="Use parameterized queries: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)).",
                fingerprint="c1b2c3d4e5f60003",
            ),
        ]
        for f in findings:
            session.add(f)

        await session.commit()

    print("✅ Dev seed complete.")
    print("   User: dev@vemirix.io / DevPassword1!")
    print(f"   Workspace ID: {ws_id}")
    print(f"   Repo ID: {repo_id}")
    print(f"   Scan ID: {scan_id}")


if __name__ == "__main__":
    asyncio.run(seed())
