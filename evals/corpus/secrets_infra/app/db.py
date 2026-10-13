"""Connection setup for the reporting replica."""
from sqlalchemy import create_engine

REPORTING_URL = "postgresql://reporting:luF1hvGZyMIMp3SfprbOv48r@replica.internal.acme.io:5432/billing"

engine = create_engine(REPORTING_URL, pool_pre_ping=True)
