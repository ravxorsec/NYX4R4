"""Request models and shared enums."""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Role(str, Enum):
    SUPER_ADMIN = "super_admin"
    SECURITY_ADMIN = "security_admin"
    ANALYST = "analyst"
    RESPONDER = "responder"
    AUDITOR = "auditor"
    READ_ONLY = "read_only"
    RED_OPERATOR = "red_operator"
    SOC_MANAGER = "soc_manager"
    THREAT_HUNTER = "threat_hunter"
    IR_LEAD = "ir_lead"
    COMPLIANCE_OFFICER = "compliance_officer"
    ENDPOINT_ADMIN = "endpoint_admin"
    NETWORK_ANALYST = "network_analyst"


ROLE_RANK = {
    Role.SUPER_ADMIN: 60,
    Role.SECURITY_ADMIN: 50,
    Role.RESPONDER: 40,
    Role.ANALYST: 30,
    Role.RED_OPERATOR: 20,
    Role.SOC_MANAGER: 45,
    Role.IR_LEAD: 42,
    Role.ENDPOINT_ADMIN: 35,
    Role.THREAT_HUNTER: 32,
    Role.NETWORK_ANALYST: 31,
    Role.AUDITOR: 10,
    Role.COMPLIANCE_OFFICER: 12,
    Role.READ_ONLY: 5,
}

# Capabilities each role holds. "write" capabilities also imply read.
CAPABILITIES = {
    Role.SUPER_ADMIN: {"read", "investigate", "respond", "admin", "red", "approve", "manage_users", "manage_tenants", "manage_agents", "audit"},
    Role.SECURITY_ADMIN: {"read", "investigate", "respond", "admin", "approve", "manage_users", "manage_agents", "audit"},
    Role.RESPONDER: {"read", "investigate", "respond", "approve"},
    Role.ANALYST: {"read", "investigate"},
    Role.AUDITOR: {"read", "audit"},
    Role.READ_ONLY: {"read"},
    Role.RED_OPERATOR: {"read", "red"},
    Role.SOC_MANAGER: {"read", "investigate", "respond", "approve", "audit"},
    Role.THREAT_HUNTER: {"read", "investigate"},
    Role.IR_LEAD: {"read", "investigate", "respond", "approve"},
    Role.COMPLIANCE_OFFICER: {"read", "audit"},
    Role.ENDPOINT_ADMIN: {"read", "investigate", "respond", "manage_agents"},
    Role.NETWORK_ANALYST: {"read", "investigate"},
}

LEVELS = ("informational", "low", "medium", "high", "critical")
LEVEL_WEIGHT = {"informational": 10, "low": 28, "medium": 50, "high": 72, "critical": 90}
LEVEL_RANK = {name: idx for idx, name in enumerate(LEVELS)}


class LoginRequest(BaseModel):
    email: str
    password: str


class MFALoginRequest(BaseModel):
    challenge: str
    code: str


class SetupRequest(BaseModel):
    organization: str = Field(min_length=2, max_length=80)
    admin_email: str
    admin_name: str = Field(min_length=2, max_length=80)
    password: str


class PasswordResetRequest(BaseModel):
    current_password: str
    new_password: str


class IngestEvent(BaseModel):
    model_config = ConfigDict(extra="allow")
    ts: str | None = None
    event_type: str = "generic"
    severity: int = 0
    source: str = "api"
    data: dict[str, Any] | None = None


class IngestRequest(BaseModel):
    source: str = "api"
    events: list[IngestEvent] = Field(min_length=1, max_length=500)

    @field_validator("events")
    @classmethod
    def cap_events(cls, v: list[IngestEvent]) -> list[IngestEvent]:
        return v[:500]


class AlertUpdate(BaseModel):
    status: Literal["new", "triaged", "investigating", "resolved", "false_positive", "closed"] | None = None
    assignee: str | None = None
    note: str | None = None


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    severity: Literal["informational", "low", "medium", "high", "critical"] = "medium"
    alert_ids: list[str] = Field(default_factory=list)
    assignee: str | None = None


class TaskCreate(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    assignee: str | None = None
    due_at: str | None = None


class PlaybookRunRequest(BaseModel):
    dry_run: bool = True
    alert_id: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)


class ApprovalRequest(BaseModel):
    approved: bool
    note: str | None = None


class ModeRequest(BaseModel):
    mode: Literal["blue", "purple", "red"]
    reason: str | None = None


class AICallIn(BaseModel):
    agent_name: str
    model: str | None = None
    tool: str | None = None
    mcp_server: str | None = None
    decision: str | None = None
    prompt: str | None = None
    output: str | None = None


class MCPServerIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    endpoint: str | None = None
    manifest: dict[str, Any] = Field(default_factory=dict)
    tool_perms: dict[str, Any] = Field(default_factory=dict)
    allowed: bool = True


class AIAssetIn(BaseModel):
    kind: Literal["model", "agent", "plugin", "vector_db", "api", "copilot"]
    name: str
    provider: str | None = None
    model: str | None = None
    version: str | None = None
    owner: str | None = None
    data_class: Literal["public", "internal", "confidential", "restricted"] = "internal"
    tools: list[str] = Field(default_factory=list)
    destinations: list[str] = Field(default_factory=list)
    status: Literal["approved", "pending", "shadow", "retired"] = "approved"
    source: str = "manual"


class IndicatorIn(BaseModel):
    ioc_type: Literal["ip", "domain", "url", "sha256", "md5", "email", "filename"]
    value: str
    confidence: float = Field(ge=0, le=1, default=0.5)
    source: str = "manual"
    tags: list[str] = Field(default_factory=list)
    expires_at: str | None = None


class SuppressionIn(BaseModel):
    rule_key: str
    match: dict[str, Any] = Field(default_factory=dict)
    reason: str
    expires_at: str | None = None


class HuntQuery(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    limit: int = Field(default=100, ge=1, le=1000)


class UserCreate(BaseModel):
    email: str
    username: str
    role: Role = Role.ANALYST
    password: str | None = None


class AgentEnrollConfirm(BaseModel):
    token: str
    hostname: str
    version: str = "0.1.0"
    site: str | None = None


class AgentHeartbeat(BaseModel):
    agent_id: str
    version: str | None = None
    status: str = "ok"
    buffer_depth: int = 0
