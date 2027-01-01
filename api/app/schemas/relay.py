"""Relay pull/result schemas (R&D §3.3.1)."""

from pydantic import BaseModel, Field, field_validator


class RelayPullRequest(BaseModel):
    zone: str

    @field_validator("zone")
    @classmethod
    def require_zone(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("zone is required")
        return cleaned


class RelayScriptPayload(BaseModel):
    name: str
    script_file: str
    execution_type: str


class RelayHostPayload(BaseModel):
    id: int
    name: str
    hostname: str
    port: int = 22
    os_type: str | None = None
    username: str | None = None
    credential_type: str | None = None
    secret: str | None = None
    key_passphrase: str | None = None
    skip_become: bool = False
    become_method: str | None = None
    become_username: str | None = None
    become_password: str | None = None
    ssh_host_key_fingerprint: str | None = None
    ssh_known_hosts_entry: str | None = None


class RelayPlaybookPayload(BaseModel):
    content: str
    # script-module files referenced by the playbook: name -> content
    sidecars: dict[str, str] = Field(default_factory=dict)


class RelayScapPayload(BaseModel):
    mode: str  # xccdf | oval
    benchmark_file: str
    content_files: list[str] = Field(default_factory=list)
    scap_profile_id: str | None = None
    # Catalog rules of the profile: tech_name / scap_rule_id / title.
    rules_payload: list[dict] = Field(default_factory=list)


class RelayJobPayload(BaseModel):
    run_id: int
    job_id: int
    job_name: str | None = None
    zone: str
    check_mode: bool = False
    execution_type: str | None = None
    profile_name: str | None = None
    package_name: str | None = None
    package_zip_b64: str | None = None
    scripts: list[RelayScriptPayload] = Field(default_factory=list)
    # script_file -> interpreter rule dicts for apply_interpreter_rules
    interpreter_rules: dict[str, list[dict]] = Field(default_factory=dict)
    hosts: list[RelayHostPayload] = Field(default_factory=list)
    env: dict[str, str] | None = None
    # Ansible playbook jobs (job.playbook_id set, no profile).
    playbook: RelayPlaybookPayload | None = None
    # OpenSCAP profiles (source_format xccdf/oval): evaluate oscap on the host.
    scap: RelayScapPayload | None = None
    # Transport flags the relay honours (WinRM endpoints, certificate checks).
    transport: dict[str, object] = Field(default_factory=dict)


class RelayResultItem(BaseModel):
    host_id: int
    rule_tech_name: str
    status: str
    message: str | None = None
    raw_output: str | None = None


class RelayHostError(BaseModel):
    host_id: int
    message: str


class RelayResultsRequest(BaseModel):
    run_id: int
    zone: str
    results: list[RelayResultItem] = Field(default_factory=list)
    host_errors: list[RelayHostError] = Field(default_factory=list)
    finished: bool = False
    error: str | None = None


class RelayAck(BaseModel):
    run_id: int
    accepted_results: int
    status: str
