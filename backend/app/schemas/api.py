from datetime import datetime
from pydantic import BaseModel, EmailStr, Field, ConfigDict


class ReadModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Register(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class Login(BaseModel):
    email: EmailStr
    password: str


class UserOut(ReadModel):
    id: str
    email: EmailStr
    role: str
    display_name: str | None = None
    created_at: datetime


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)


class ProjectOut(ReadModel):
    id: str
    name: str
    description: str
    owner_id: str
    archived_at: datetime | None = None
    created_at: datetime


class TargetIn(BaseModel):
    url: str = Field(max_length=2048)
    permitted_hosts: list[str] = Field(min_length=1, max_length=10)
    permitted_ports: list[int] = Field(min_length=1, max_length=20)
    permitted_paths: list[str] = Field(min_length=1, max_length=20)
    authorization_acknowledged: bool


class TargetOut(ReadModel):
    id: str
    project_id: str
    url: str
    permitted_hosts: list[str]
    permitted_ports: list[int]
    permitted_paths: list[str]
    authorization_acknowledged: bool
    archived_at: datetime | None = None
    created_at: datetime


class ScanOut(ReadModel):
    id: str
    target_id: str
    created_by: str
    status: str
    progress: int
    logs: list[str]
    result: dict | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class FindingOut(ReadModel):
    id: str
    scan_id: str
    project_id: str | None = None
    target_id: str | None = None
    endpoint_url: str | None = None
    title: str
    severity: str
    confidence: str | None = None
    description: str
    cwe: str | None = None
    owasp: str | None = None
    impact: str | None = None
    remediation: str | None = None
    detection_source: str | None = None
    sources: list[str] | None = None
    verification_status: str | None = None
    finding_status: str | None = None
    priority: int | None = None
    first_discovered: datetime | None = None
    last_observed: datetime | None = None


class ServiceOut(ReadModel):
    id: str
    scan_id: str
    host: str
    port: int
    protocol: str
    service_name: str | None = None
    product: str | None = None
    version: str | None = None


class EndpointOut(ReadModel):
    id: str
    scan_id: str
    url: str
    method: str
    status_code: int | None = None
    query_parameters: list[str] | None = None
    source: str | None = None


class EvidenceOut(ReadModel):
    id: str
    scan_id: str
    finding_id: str | None
    kind: str
    data: dict
    created_at: datetime


class HistoryOut(ReadModel):
    id: str
    finding_id: str
    actor_id: str | None
    action: str
    old_status: str | None
    new_status: str | None
    note: str | None
    created_at: datetime


class ProfileUpdate(BaseModel):
    display_name: str | None = Field(default=None, max_length=120)
    email: EmailStr | None = None
    current_password: str | None = None
    new_password: str | None = Field(default=None, min_length=12, max_length=128)


class ReportCreate(BaseModel):
    project_id: str
    scan_id: str | None = None
    title: str = Field(min_length=3, max_length=180)
    finding_statuses: list[str] = Field(
        default_factory=lambda: [
            "potential",
            "confirmed",
            "accepted_risk",
            "resolved",
            "false_positive",
        ],
        min_length=1,
    )


class ReportOut(ReadModel):
    id: str
    project_id: str | None
    scan_id: str | None
    generated_by: str | None
    title: str | None
    format: str
    filters: dict | None
    summary: dict | None
    created_at: datetime
