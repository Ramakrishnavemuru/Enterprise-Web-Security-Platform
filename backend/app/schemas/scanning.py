from typing import Literal
from pydantic import BaseModel, Field


class ProbeInput(BaseModel):
    path: str = Field(max_length=512)
    parameter: str = Field(
        min_length=1, max_length=80, pattern=r"^[A-Za-z_][A-Za-z0-9_-]*$"
    )
    kind: Literal["sql_error", "xss_reflection"]


class LabAccounts(BaseModel):
    account_a_token: str = Field(min_length=8, max_length=4096)
    account_b_token: str = Field(min_length=8, max_length=4096)
    protected_path: str = Field(max_length=512)
    own_resource_path: str = Field(max_length=512)
    other_resource_path: str = Field(max_length=512)
    role_restricted_path: str | None = Field(default=None, max_length=512)
    role_a_allowed: bool = False
    role_b_allowed: bool = True
    logout_path: str | None = Field(default=None, max_length=512)


class ScanConfig(BaseModel):
    nmap: bool = False
    http_analysis: bool = True
    endpoint_discovery: bool = True
    permitted_ports: list[int] = Field(default_factory=list, max_length=20)
    max_requests: int = Field(default=20, ge=1, le=100)
    max_concurrency: int = Field(default=2, ge=1, le=4)
    requests_per_second: float = Field(default=2.0, gt=0, le=5)
    request_timeout: float = Field(default=5.0, ge=0.5, le=15)
    nmap_timeout: int = Field(default=30, ge=5, le=120)
    max_response_bytes: int = Field(default=65536, ge=1024, le=262144)
    auth_tests: LabAccounts | None = None
    probes: list[ProbeInput] = Field(default_factory=list, max_length=10)


class FindingUpdate(BaseModel):
    finding_status: Literal[
        "potential", "confirmed", "false_positive", "resolved", "accepted_risk"
    ]
    verification_status: Literal["unverified", "verified", "rejected"]
    note: str = Field(min_length=1, max_length=2000)


class ImportSpec(BaseModel):
    specification: dict
