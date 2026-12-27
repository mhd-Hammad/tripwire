"""Live Call Guard: analyse a phone conversation while it is happening.

The browser turns speech into text and sends only that text over a WebSocket (no audio leaves the
browser for this server, and nothing is stored). After every sentence the whole conversation so far
is scored again with the same fixed rules and scoring table used for messages, so the risk climbs
as the caller reveals what they want. A slower AI pass (every few seconds, while the conversation
grows) adds the manipulation tactics it notices. New high-risk findings raise an alert at once.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field

from fastapi import WebSocket, WebSocketDisconnect

from app.llm import LLMClient
from app.models import ExtractedClaims, Explanation, Verdict
from app.pipeline import patterns
from app.pipeline.explainer import HEADLINES, report_draft, safety_steps, template_summary
from app.pipeline.extractor import extract
from app.pipeline.message_rules import check_message_rules
from app.pipeline.scam_types import classify, signal_codes
from app.pipeline.scoring import score
from app.pipeline.tactics import read_tactics

log = logging.getLogger("tripwire.live")

MAX_SEGMENT_CHARS = 600
MAX_TRANSCRIPT_CHARS = 30_000
MAX_SESSION_S = 15 * 60
IDLE_TIMEOUT_S = 120
AI_REFRESH_S = 7.0
AI_MAX_CALLS = 10
AI_WINDOW_CHARS = 4000
ALERT_MIN_WEIGHT = 20

# code -> (headline, what to do right now)
ALERTS: dict[str, tuple[str, str]] = {
    "pay_gift_card": ("They asked for gift cards", "No real company or agency takes payment in gift cards. Hang up."),
    "pay_crypto": ("They asked for cryptocurrency", "Crypto payments cannot be reversed and real agencies never ask for them. Hang up."),
    "pay_wire_service": ("They asked for a money transfer", "Western Union and MoneyGram payments are almost impossible to recover. Hang up."),
    "asks_for_secrets": ("They want a code, PIN or password", "Never read out a code, PIN or password. Hang up and call the company on the number on your card."),
    "remote_access": ("They want control of your device", "Do not install anything or let them connect. Hang up."),
    "tech_support_scare": ("A fake virus alert", "Real companies do not call about viruses. Hang up and do not touch your computer."),
    "threat_or_arrest": ("They are threatening you", "Pressure and threats are a scam tactic. Hang up and look up the real number yourself."),
    "secrecy": ("They told you to keep it secret", "Scammers cut you off from people who could help. Talk to someone you trust."),
    "impersonates_authority": ("They claim to be an authority", "Agencies contact you by official mail. Hang up and call the agency using a number you look up yourself."),
    "fee_to_release": ("They want a fee first", "Real prizes, refunds and parcels never need an upfront fee. Hang up."),
    "premium_rate_number": ("A premium-rate number", "Calling it can charge you per minute. Do not call."),
}


@dataclass
class LiveSession:
    llm: LLMClient
    started: float = field(default_factory=time.monotonic)
    segments: list[str] = field(default_factory=list)
    chars: int = 0
    tactics: list[str] = field(default_factory=list)
    sender: str | None = None
    brands: list[str] = field(default_factory=list)
    ai_calls: int = 0
    ai_last_at: float = 0.0
    ai_seen_chars: int = 0
    ai_running: bool = False
    alerted: set[str] = field(default_factory=set)

    @property
    def text(self) -> str:
        return " ".join(self.segments)

    def add(self, segment: str) -> bool:
        segment = " ".join(segment.split())[:MAX_SEGMENT_CHARS]
        if not segment or self.chars + len(segment) > MAX_TRANSCRIPT_CHARS:
            return False
        self.segments.append(segment)
        self.chars += len(segment) + 1
        return True

    def claims(self) -> ExtractedClaims:
        text = self.text
        return ExtractedClaims(
            transcript=text,
            claimed_sender=self.sender,
            brands=self.brands,
            phone_numbers=patterns.find_phone_numbers(text),
            emails=patterns.find_emails(text),
            tactics=self.tactics,
            degraded=False,
        )

    def verdict(self) -> Verdict:
        claims = self.claims()
        evidence = [check_message_rules(claims), read_tactics(claims)]
        v = score(claims, evidence)
        if v.verdict != "likely_safe":
            v.scam_type = classify(signal_codes(evidence, {r.code for r in v.reasons}), claims)
        return v

    def new_alerts(self, v: Verdict) -> list[dict]:
        out = []
        for r in v.reasons:
            if r.code in self.alerted or r.weight < ALERT_MIN_WEIGHT:
                continue
            self.alerted.add(r.code)
            title, advice = ALERTS.get(r.code, (r.message.rstrip("."), "Be careful. If in doubt, hang up and contact them using details you already have."))
            out.append({"type": "alert", "code": r.code, "severity": r.severity, "title": title, "advice": advice})
        return out

    def ai_due(self) -> bool:
        return (
            not self.ai_running
            and self.ai_calls < AI_MAX_CALLS
            and self.chars - self.ai_seen_chars >= 40
            and time.monotonic() - self.ai_last_at >= AI_REFRESH_S
        )

    async def refresh_ai(self) -> bool:
        """Ask the AI reading step about the latest stretch of conversation. Returns True when it changed anything."""
        self.ai_running = True
        self.ai_calls += 1
        self.ai_last_at = time.monotonic()
        self.ai_seen_chars = self.chars
        try:
            claims = await extract(self.llm, text=self.text[-AI_WINDOW_CHARS:])
        except Exception as exc:  # noqa: BLE001 - the fixed rules keep working without it
            log.info("live ai step unavailable: %s", type(exc).__name__)
            return False
        finally:
            self.ai_running = False
        if claims.degraded:
            return False
        changed = set(claims.tactics) != set(self.tactics) or (claims.claimed_sender and claims.claimed_sender != self.sender)
        self.tactics = sorted(set(self.tactics) | set(claims.tactics))  # a tactic once noticed stays noticed
        self.sender = claims.claimed_sender or self.sender
        self.brands = claims.brands or self.brands
        return bool(changed)


def update_event(v: Verdict, s: LiveSession) -> dict:
    return {
        "type": "update",
        "score": v.score,
        "verdict": v.verdict,
        "confidence": v.confidence,
        "scam_type": v.scam_type.name if v.scam_type else None,
        "reasons": [{"code": r.code, "severity": r.severity, "message": r.message} for r in v.reasons],
        "tactics": s.tactics,
        "sender": s.sender,
        "ai_checks": s.ai_calls,
        "seconds": int(time.monotonic() - s.started),
    }


def final_event(v: Verdict) -> dict:
    v.explanation = Explanation(
        headline=HEADLINES[v.verdict],
        summary=template_summary(v),
        steps=safety_steps(v),
        report_draft=report_draft(v),
        source="template",
    )
    return {"type": "ended", "verdict": v.model_dump(mode="json")}


async def run_session(ws: WebSocket, llm: LLMClient) -> None:
    s = LiveSession(llm=llm)
    send_lock = asyncio.Lock()
    tasks: set[asyncio.Task] = set()

    async def send(obj: dict) -> None:
        async with send_lock:
            await ws.send_text(json.dumps(obj, ensure_ascii=False))

    async def push() -> None:
        v = s.verdict()
        await send(update_event(v, s))
        for alert in s.new_alerts(v):
            await send(alert)

    async def ai_pass() -> None:
        if await s.refresh_ai():
            await push()

    await send({"type": "ready", "max_seconds": MAX_SESSION_S})
    try:
        while True:
            remaining = MAX_SESSION_S - (time.monotonic() - s.started)
            if remaining <= 0:
                await send({"type": "notice", "message": "The 15 minute limit was reached."})
                break
            try:
                raw = await asyncio.wait_for(ws.receive_text(), timeout=min(IDLE_TIMEOUT_S, remaining))
            except asyncio.TimeoutError:
                await send({"type": "notice", "message": "No speech for a while, so the session was closed."})
                break
            except (KeyError, RuntimeError):  # a binary frame or a socket that is already closed
                break
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            kind = msg.get("type") if isinstance(msg, dict) else None
            if kind == "stop":
                break
            if kind == "text" and isinstance(msg.get("text"), str):
                if s.add(msg["text"]):
                    await push()
                    if s.ai_due():
                        t = asyncio.create_task(ai_pass())
                        tasks.add(t)
                        t.add_done_callback(tasks.discard)
        await send(final_event(s.verdict()))
    except WebSocketDisconnect:
        pass
    finally:
        for t in tasks:
            t.cancel()
