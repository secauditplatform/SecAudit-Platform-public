"""Finding campaign schemas (R&D §3.2.4)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


CampaignStatus = Literal["open", "in_progress", "closed"]


class FindingCampaignCreate(BaseModel):
    profile_id: int
    rule_tech_name: str
    scope_site: str | None = None
    scope_environment: str | None = None
    scope_tags: list[str] = Field(default_factory=list)

    @field_validator("rule_tech_name")
    @classmethod
    def require_rule(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("rule_tech_name is required")
        return cleaned

    @field_validator("scope_site", "scope_environment")
    @classmethod
    def blank_to_none(cls, value: str | None) -> str | None:
        return (value or "").strip() or None


class FindingCampaignUpdate(BaseModel):
    status: CampaignStatus | None = None
    scope_site: str | None = None
    scope_environment: str | None = None
    scope_tags: list[str] | None = None

    @field_validator("scope_site", "scope_environment")
    @classmethod
    def blank_to_none(cls, value: str | None) -> str | None:
        return (value or "").strip() or None


class CampaignProgressRead(BaseModel):
    hosts_total: int
    fail: int
    pass_count: int
    waived: int


class FindingCampaignRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    profile_id: int
    profile_name: str | None = None
    rule_tech_name: str
    scope_site: str | None = None
    scope_environment: str | None = None
    scope_tags: list[str] = Field(default_factory=list)
    status: str
    owner_sub: str | None = None
    created_at: datetime
    updated_at: datetime
    progress: CampaignProgressRead


class FindingCampaignRemediateRequest(BaseModel):
    change_ticket: str | None = None


class FindingCampaignRemediateResponse(BaseModel):
    remediation_job_id: int
    remediation_run_id: int | None = None
    approval_pending: bool = False
