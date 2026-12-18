"""Point an in-memory job at the profile stored on this run.

The jobs row keeps the first profile. Extra runs set run.profile_id. The override
is marked committed so a later db.commit() does not rewrite the job row.
"""

from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value


def apply_run_profile(db: Session, job, run):
    del db
    if job is None:
        return None
    profile_id = getattr(run, "profile_id", None)
    if not profile_id or profile_id == job.profile_id:
        return job
    set_committed_value(job, "profile_id", profile_id)
    if hasattr(job, "profile_version_id"):
        set_committed_value(job, "profile_version_id", None)
    if hasattr(job, "remediation_script_id"):
        set_committed_value(job, "remediation_script_id", getattr(run, "remediation_script_id", None))
    return job
