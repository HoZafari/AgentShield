from __future__ import annotations

from enum import StrEnum
from pydantic import BaseModel, ConfigDict, Field


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    tool: str = Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9_.:-]+$")
    action: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.:-]+$")
    resource: str = Field(min_length=1, max_length=512)
    risk: RiskLevel = RiskLevel.LOW
    purpose: str | None = Field(default=None, max_length=500)


class AuthorizationResponse(BaseModel):
    decision: str
    reason: str
    agent_id: str
    approval_id: str | None = None
    audit_event_id: str


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved: bool
    reviewer: str = Field(min_length=1, max_length=128)
    rationale: str = Field(min_length=10, max_length=1000)