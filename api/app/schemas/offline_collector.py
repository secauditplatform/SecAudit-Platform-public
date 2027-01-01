"""Offline collector schemas (R&D §3.3.2)."""

from pydantic import BaseModel


class CollectorImportRead(BaseModel):
    run_id: int
    job_id: int
    host_id: int
    host_created: bool
    results_count: int
    status: str
    ingress: str | None = None
