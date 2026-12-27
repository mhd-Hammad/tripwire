"""Shared result shape for the evidence tools. The scoring engine consumes the signals."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high"]


class Signal(BaseModel):
    code: str  # stable identifier, e.g. "ip_literal_host"
    severity: Severity
    message: str  # plain-language explanation shown to the user


class Evidence(BaseModel):
    tool: str
    target: str
    ok: bool = True  # False when the check could not run (network error, timeout)
    signals: list[Signal] = Field(default_factory=list)
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
