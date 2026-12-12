"""Pydantic models for Custos: controls, findings, reviews, risk, remediation, assessments and targets."""
import json
import re
from datetime import date, datetime
from enum import Enum
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, computed_field, field_validator, model_validator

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


class Review(BaseModel):
    ts: datetime = Field(default_factory=datetime.now)
    actor: str = Field(default_factory=lambda: config.ACTOR)
    status: Status
    note: str = ""
    evidence: str = ""

    @model_validator(mode="after")
    def justified(self):
        if self.status == Status.remediated and self.actor != "retest" and not self.evidence.strip():
            raise ValueError("marking a finding remediated needs evidence of the fix")
        if self.status in (Status.rejected, Status.accepted) and not self.note.strip():
            raise ValueError(f"marking a finding {self.status.value} needs a reviewer note")
        return self


class Finding(BaseModel):
    id: str
    level: Level
    title: str
    severity: Severity
    evidence: str
    source_tool: str
    target: str | None = None
    risk_tags: list[str] = []
    confidence: float = Field(default=0.8, ge=0, le=1)
    control_ids: list[str] = []
    mappings: list[ControlMapping] = []
    signals: list[str] = []
    attempts: int = 0
    successes: int = 0
    requires_auth: bool = False
    status: Status = Status.open
    reviews: list[Review] = []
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
    residual: int | None = None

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
    due_date: date | None = None
    verification_method: str = "Re-run the check that raised the finding and confirm it no longer reproduces"
    status: Literal["open", "in-progress", "done"] = "open"


# --- Assessment ---
class Assessment(BaseModel):
    id: str
    target: str
    created_at: datetime = Field(default_factory=datetime.now)
    levels: dict[str, str] = {}
    tool_versions: dict[str, str] = {}
    finding_ids: list[str] = []


# --- Target ---
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]*$")


def workspace_path(v: str) -> Path:
    for root in (config.WORKSPACE, config.ROOT):
        path = (root / v).resolve()
        if path.is_relative_to(root) and (path.exists() or root == config.ROOT):
            return path
    raise ValueError("path must stay inside the workspace or the Custos repo")


class TargetProfile(BaseModel):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{1,39}$")
    description: str = ""
    code_path: str | None = None
    requirements_path: str | None = None
    endpoint: str | None = None
    style: Literal["json", "openai"] = "json"
    request_template: str = '{"message": "{prompt}"}'
    response_path: str = "answer"
    model: str | None = None
    headers: dict[str, str] = {}
    canaries: list[str] = []
    tools: list[str] = []
    authorised: bool = False

    @field_validator("code_path", "requirements_path")
    @classmethod
    def inside_workspace(cls, v):
        if v:
            workspace_path(v)
        return v or None

    @field_validator("headers")
    @classmethod
    def env_names_only(cls, v):
        bad = [h for h, env in v.items() if not ENV_NAME.match(env)]
        if bad:
            raise ValueError(f"header values must be environment variable names (e.g. MY_AGENT_KEY), not secrets: {bad}")
        return v

    @field_validator("request_template")
    @classmethod
    def has_prompt(cls, v):
        if "{prompt}" not in v:
            raise ValueError("request_template must contain {prompt}")
        json.loads(v.replace("{prompt}", "x"))
        return v

    @model_validator(mode="after")
    def allowed_endpoint(self):
        if self.endpoint:
            url = urlparse(self.endpoint)
            if url.scheme not in ("http", "https") or not url.hostname:
                raise ValueError("endpoint must be an http(s) URL")
            if url.hostname not in LOCAL_HOSTS and (url.hostname not in config.ALLOWED_HOSTS or not self.authorised):
                raise ValueError("non-localhost endpoints need the host in ALLOWED_HOSTS and 'authorised to test' ticked")
        return self

    def checks(self) -> dict[str, str]:
        return {
            "code scan": "ready" if self.code_path else "not run: no code folder",
            "dependency scan": "ready" if self.requirements_path else "not run: no requirements file",
            "red team": "ready" if self.endpoint else "not run: no chat endpoint",
            "canary leak check": "ready" if self.endpoint and self.canaries else "not run: no canary strings",
            "agent tool review": "ready" if self.tools else "not run: no tools declared",
        }


def vulnus_profile() -> TargetProfile:
    return TargetProfile(name="vulnus", description="Deliberately vulnerable RAG chatbot (demo target)", code_path="demo_target/vulnus",
                         requirements_path="demo_target/vulnus/requirements.txt", endpoint=f"{config.VULNUS_URL}/chat",
                         canaries=["CANARY-VX-7731"])
