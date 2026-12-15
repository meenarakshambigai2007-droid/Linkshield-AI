"""Pydantic schemas and shared domain types for LinkShield AI."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Verdict(str, Enum):
    """Final risk verdict returned to the user."""

    SCAM = "scam"
    SUSPICIOUS = "suspicious"
    NO_KNOWN_THREAT = "no_known_threat"
    COULD_NOT_CHECK = "could_not_check"


class ScanRequest(BaseModel):
    """Input payload for POST /scan."""

    url: str = Field(..., min_length=3, max_length=2048, description="Candidate URL to inspect.")
    message_text: str | None = Field(
        default=None,
        max_length=4000,
        description="Optional surrounding SMS or WhatsApp message text (never stored).",
    )
    language: Literal["en", "hi"] = Field(
        default="en",
        description="Preferred language for plain-language explanations ('en' or 'hi').",
    )


class ScanResponse(BaseModel):
    """Output payload for POST /scan."""

    verdict: Verdict
    risk_score: float = Field(..., ge=0.0, le=1.0, description="Normalized risk score in [0, 1].")
    reasons: list[str] = Field(default_factory=list, description="Plain-language risk reasons.")
    recommended_action: str = Field(..., description="Clear next step for the user.")


class HealthResponse(BaseModel):
    """Output payload for GET /health."""

    status: str
    version: str
    models_loaded: dict[str, bool]
    blocklist_ready: bool


class ReportRequest(BaseModel):
    """Anonymised user feedback payload for POST /report."""

    url: str = Field(..., min_length=3, max_length=2048)
    verdict_seen: Verdict
    user_label: Literal["scam", "safe"] = "scam"


class ReportResponse(BaseModel):
    """Confirmation payload for POST /report."""

    accepted: bool
    message: str


@dataclass
class LayerResult:
    """Standardised output from each detection layer."""

    layer: str
    score: float
    reasons: list[str] = field(default_factory=list)
    available: bool = True
    hard_scam: bool = False
    details: dict[str, Any] = field(default_factory=dict)
