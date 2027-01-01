from datetime import datetime
from typing import Annotated, Generic, Literal, TypeVar

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

T = TypeVar("T")



def _strip_str(value: object) -> object:
    if isinstance(value, str):
        return value.strip()
    return value


StrippedStr = Annotated[str, BeforeValidator(_strip_str)]


class PaginatedResponse(BaseModel, Generic[T]):
    items: list[T]
    total: int
    offset: int
    limit: int


class AuditLogRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    actor_username: str
    actor_roles: list[str] | None = None
    action: str
    resource_type: str
    resource_id: str | None = None
    resource_name: str | None = None
    outcome: Literal["success", "failed", "skipped"]
    ip_address: str | None = None
    user_agent: str | None = None
    metadata_json: dict | None = None


class AuditMetricPoint(BaseModel):
    label: str
    count: int


class AuditTimelinePoint(BaseModel):
    day: str
    count: int


class AuditOverviewRead(BaseModel):
    total_events: int
    period_days: int
    events_over_time: list[AuditTimelinePoint]
    top_actions: list[AuditMetricPoint]
    top_actors: list[AuditMetricPoint]
    outcomes: list[AuditMetricPoint]
    resource_types: list[AuditMetricPoint]


SearchResultType = Literal["host", "job", "run", "profile", "remediation"]



class SearchResultItem(BaseModel):
    type: SearchResultType
    id: int
    title: str
    subtitle: str | None = None
    href: str
    score: int | None = None


class SearchResponse(BaseModel):
    items: list[SearchResultItem]
    query: str


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str = "2.3.0"


class ComponentHealth(BaseModel):
    status: Literal["ok", "error"]
    detail: str | None = None


class ReadinessResponse(BaseModel):
    status: Literal["ok", "error"]
    app_name: str
    version: str = "2.3.0"
    components: dict[str, ComponentHealth]


class SystemHealthResponse(BaseModel):
    status: Literal["ok", "error"]
    components: dict[str, ComponentHealth]
    queues: dict[str, int]
    retention_days: int
    # False = one administrator may run remediation alone and approve their own request.
    remediation_approval_required: bool


class SystemHealthSettingsUpdate(BaseModel):
    retention_days: int | None = Field(default=None, ge=0, le=3650)
    remediation_approval_required: bool | None = None


class SystemHealthSettingsRead(BaseModel):
    retention_days: int
    remediation_approval_required: bool


# --- Categories ---

