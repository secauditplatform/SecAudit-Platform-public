"""Host counters for a job run. Shards and the single-task path both call this."""

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from secaudit_core.enums import CheckStatus
from secaudit_core.models import CheckResult, JobRun, JobRunHost

_HOST_SKIP_RULES = ("HOST_UNREACHABLE", "HOST_BUSY")


def seed_run_progress(db: Session, job_run: JobRun, host_ids: list[int]) -> None:
    if job_run.hosts_total is not None:
        return
    unique = list(dict.fromkeys(int(host_id) for host_id in host_ids))
    job_run.hosts_total = len(unique)
    job_run.hosts_done = 0
    job_run.hosts_failed = 0
    for host_id in unique:
        db.add(JobRunHost(job_run_id=job_run.id, host_id=host_id, status="pending"))


def finish_run_host(db: Session, job_run_id: int, host_id: int, *, crashed: bool) -> None:
    row = db.get(JobRunHost, (job_run_id, host_id))
    if row is None or row.status in ("done", "failed"):
        return
    failed = crashed or _host_failed(db, job_run_id, host_id)
    row.status = "failed" if failed else "done"
    values: dict = {"hosts_done": func.coalesce(JobRun.hosts_done, 0) + 1}
    if failed:
        values["hosts_failed"] = func.coalesce(JobRun.hosts_failed, 0) + 1
    db.execute(update(JobRun).where(JobRun.id == job_run_id).values(**values))


def _host_failed(db: Session, job_run_id: int, host_id: int) -> bool:
    count = db.execute(
        select(func.count())
        .select_from(CheckResult)
        .where(
            CheckResult.job_run_id == job_run_id,
            CheckResult.host_id == host_id,
            or_(
                CheckResult.status == CheckStatus.ERROR,
                CheckResult.rule_tech_name.in_(_HOST_SKIP_RULES),
            ),
        )
    ).scalar_one()
    return int(count or 0) > 0
