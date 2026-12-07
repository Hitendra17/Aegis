from datetime import datetime, timezone
from sqlmodel import SQLModel, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Target(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str
    base_url: str
    authorization_confirmed: bool = False
    owner_id: str = Field(default="local", index=True)
    created_at: datetime = Field(default_factory=utcnow)


class User(SQLModel, table=True):
    id: str = Field(primary_key=True)
    owner_id: str = Field(unique=True)
    api_key_hash: str
    role: str = "member"
    active: bool = True
    created_at: datetime = Field(default_factory=utcnow)


class Scan(SQLModel, table=True):
    id: str = Field(primary_key=True)
    target_id: int = Field(foreign_key="target.id")
    status: str = "queued"
    created_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    artifact_path: str | None = None
    started_at: datetime | None = None
    lease_expires_at: datetime | None = None
    worker_id: str | None = None
    cancel_requested: bool = False


class Finding(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    scan_id: str = Field(foreign_key="scan.id", index=True)
    title: str
    severity: str = "info"
    confidence: float = 1.0
    evidence: str
    verified: bool = False
    category: str = "unknown"
    endpoint: str = ""
    severity_rationale: str | None = None
    remediation: str | None = None


class ScanEvent(SQLModel, table=True):
    __tablename__ = "scan_event"

    id: int | None = Field(default=None, primary_key=True)
    scan_id: str = Field(foreign_key="scan.id", index=True)
    event_type: str
    payload: str
    created_at: datetime = Field(default_factory=utcnow)


class AuditEvent(SQLModel, table=True):
    __tablename__ = "audit_event"

    id: int | None = Field(default=None, primary_key=True)
    owner_id: str = Field(index=True)
    action: str
    resource_type: str
    resource_id: str | None = None
    metadata_json: str = "{}"
    created_at: datetime = Field(default_factory=utcnow)
