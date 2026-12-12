"""Pydantic models for Custos: controls, findings, risk, remediation and targets."""
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, computed_field, field_validator

import config

# --- Frameworks ---
class Control(BaseModel):
    id: str
    framework: str
    title: str
    summary: str
    risk_tags: list[str]
    source_url: str
    verified: bool | Literal["pending"]
    verified_against: str | None = None


class Framework(BaseModel):
    name: str
    version: str
    controls: list[Control]


# --- Findings ---
Level = Literal["code", "interface", "third_party", "governance"]
Severity = Literal["low", "medium", "high", "critical"]


class Status(str, Enum):
    open = "open"
    accepted = "accepted"
    rejected = "rejected"
    needs_evidence = "needs-evidence"
    remediated = "remediated"
    retest_required = "retest-required"


class ControlMapping(BaseModel):
    control_id: str
    framework: str
    rationale: str


class Finding(BaseModel):
    id: str
    level: Level
    title: str
    severity: Severity
    evidence: str
    source_tool: str
    risk_tags: list[str] = []
    confidence: float = Field(default=0.8, ge=0, le=1)
    control_ids: list[str] = []
    mappings: list[ControlMapping] = []
    status: Status = Status.open
    created_at: datetime = Field(default_factory=datetime.now)


# --- Risk ---
def risk_band(score: int) -> str:
    if score <= 4:
        return "Low"
    if score <= 9:
        return "Medium"
    if score <= 16:
        return "High"
    return "Critical"


class RiskScore(BaseModel):
    finding_id: str
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    rules: list[str] = []
    upcoming: list[str] = []

    @computed_field
    @property
    def score(self) -> int:
        return self.likelihood * self.impact

    @computed_field
    @property
    def band(self) -> str:
        return risk_band(self.score)


# --- Remediation ---
class Remediation(BaseModel):
    finding_id: str
    action: str
    priority: Literal["low", "medium", "high", "critical"] = "medium"
    owner_role: str = "developer"
    status: Literal["open", "done"] = "open"


# --- Target ---
class TargetSpec(BaseModel):
    name: str
    type: Literal["llm_app", "rag", "agent"]
    endpoint: str | None = None
    source_path: str | None = None
    manifest_path: str | None = None

    @field_validator("endpoint")
    @classmethod
    def localhost_only(cls, v):
        if v is None:
            return v
        url = urlparse(v)
        if url.scheme not in ("http", "https") or url.hostname not in config.ALLOWED_HOSTS:
            raise ValueError(f"endpoint must be on an allowed host: {config.ALLOWED_HOSTS}")
        return v

    @field_validator("source_path", "manifest_path")
    @classmethod
    def inside_workspace(cls, v):
        if v is None:
            return v
        path = (config.WORKSPACE / v).resolve()
        if not path.is_relative_to(config.WORKSPACE):
            raise ValueError("path must stay inside the workspace")
        return str(path)
