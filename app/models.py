"""Data shapes passed between pipeline steps."""

from __future__ import annotations

from pydantic import BaseModel, Field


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
    degraded: bool = False  # True when the model step failed and only pattern matching ran
    model: str | None = None  # which model produced the structured fields
    fallback_model_used: bool = False
