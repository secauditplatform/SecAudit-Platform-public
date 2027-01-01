from datetime import datetime

from pydantic import BaseModel, Field, field_validator


class RelayAgentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    zone: str = Field(min_length=1, max_length=64)

    @field_validator("name", "zone")
    @classmethod
    def strip_value(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("value is required")
        return cleaned


class RelayAgentRead(BaseModel):
    id: int
    name: str
    zone: str
    status: str
    last_seen_at: datetime | None = None
    created_at: datetime | None = None
    revoked_at: datetime | None = None

    model_config = {"from_attributes": True}


class RelayAgentCreated(RelayAgentRead):
    token: str
    signing_key: str
