"""Data shapes passed between pipeline steps."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.pipeline.evidence import Evidence


class PaymentRequest(BaseModel):
    method: str = Field(max_length=80)  # for example gift card, crypto, wire transfer
    detail: str = Field(default="", max_length=300)


class ExtractedClaims(BaseModel):
    transcript: str = ""  # the message text; for screenshots, the text read from the image
    language: str = "unknown"
    claimed_sender: str | None = None  # who the message says it is from
    brands: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    phone_numbers: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    payment_requests: list[PaymentRequest] = Field(default_factory=list)
    claims: list[str] = Field(default_factory=list)  # key assertions the message makes
    tactics: list[str] = Field(default_factory=list)  # manipulation tactics the AI reading step noticed (fixed vocabulary)
    qr_urls: list[str] = Field(default_factory=list)  # links read from QR codes in a screenshot
    degraded: bool = False  # True when the model step failed and only pattern matching ran
    model: str | None = None  # which model produced the structured fields
    fallback_model_used: bool = False


class ScamType(BaseModel):
    id: str
    name: str
    how_it_works: list[str]


class AnalystOpinion(BaseModel):
    risk: int  # 0 to 100, the AI analyst's own judgement
    reasons: list[str]
    model: str | None = None


class Reason(BaseModel):
    code: str
    severity: str
    message: str
    weight: int
    tool: str
    target: str = ""


class Explanation(BaseModel):
    headline: str
    summary: str  # plain-language reasons, in the message's language when the model is available
    steps: list[str]  # what to do now
    report_draft: str  # text the user can paste into a scam report
    source: Literal["model", "template"]  # template means the model step was unavailable or rejected


class Verdict(BaseModel):
    verdict: Literal["likely_safe", "suspicious", "scam"]
    score: int  # 0 to 100
    confidence: Literal["high", "medium", "low"]
    reasons: list[Reason]  # strongest first
    caveats: list[str]  # things that limit how far the verdict can be trusted
    claims: ExtractedClaims
    evidence: list[Evidence]
    scam_type: ScamType | None = None
    evidence_score: int | None = None  # the fixed checks alone, before the AI analyst's opinion
    analyst: AnalystOpinion | None = None
    explanation: Explanation | None = None
