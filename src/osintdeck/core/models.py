"""Shared data models used by modules, the runner, the API and the CLI."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class InputType(StrEnum):
    DOMAIN = "domain"
    IP = "ip"
    URL = "url"
    EMAIL = "email"
    HASH = "hash"
    TEXT = "text"
    FILE = "file"
    PASSWORD = "password"  # noqa: S105 - enum label, not a credential


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Finding(BaseModel):
    """A human-readable observation produced by a module."""

    title: str
    severity: Severity = Severity.INFO
    detail: str = ""


class Output(BaseModel):
    """What a module returns from ``run``."""

    data: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)

    def add(self, title: str, severity: Severity = Severity.INFO, detail: str = "") -> None:
        self.findings.append(Finding(title=title, severity=severity, detail=detail))


class ModuleResult(BaseModel):
    """The envelope returned by the runner for a single module execution."""

    module: str
    target: str
    status: Literal["ok", "error", "skipped"]
    data: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    error: str | None = None
    duration_ms: int = 0
    cached: bool = False

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max((f.severity for f in self.findings), key=lambda s: s.rank)


class ModuleInfo(BaseModel):
    """Public description of a module, as listed by ``/api/modules``."""

    name: str
    title: str
    description: str
    category: str
    input_types: list[InputType]
    requires_key: str | None = None
    available: bool = True
