"""Run the whole investigation: extract claims, gather evidence in parallel, score."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.llm import LLMClient
from app.models import ExtractedClaims, Verdict
from app.pipeline.domain_age import check_domain_age
from app.pipeline.evidence import Evidence
from app.pipeline.analyst import ask_analyst, combine
from app.pipeline.explainer import explain
from app.pipeline.extractor import ExtractionError, extract
from app.pipeline.lookalike import check_lookalike
from app.pipeline.message_rules import check_message_rules
from app.pipeline.qr import read_qr_codes
from app.pipeline.redirects import trace_redirects
from app.pipeline.scam_types import classify, signal_codes
from app.pipeline.tactics import read_tactics
from app.pipeline.scoring import score
from app.pipeline.tls_check import check_tls
from app.pipeline.urlutil import hostname_of, is_ip_literal, normalize_url, registered_domain

log = logging.getLogger("tripwire.analyze")

MAX_URLS = 5
TOOL_TIMEOUT_S = 12.0

# Senders that anyone can register, so an email address at one says nothing about a brand.
_FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "proton.me", "protonmail.com", "aol.com", "live.com", "mail.com", "gmx.com"}


EventSink = Callable[[dict], Awaitable[None]]


async def _noop(_: dict) -> None:
    return None


@dataclass
class Tools:
    """Network tools, injectable so tests can run without the internet."""

    redirects: Callable[[str], Awaitable[Evidence]] = trace_redirects
    domain_age: Callable[[str], Awaitable[Evidence]] = check_domain_age
    tls: Callable[[str], Awaitable[Evidence]] = check_tls


async def _guard(tool: str, target: str, coro: Awaitable[Evidence], emit: EventSink = _noop) -> Evidence:
    """A tool failing or hanging must never take down the investigation. Progress is reported as it happens."""
    await emit({"type": "check", "status": "running", "tool": tool, "target": target})
    try:
        ev = await asyncio.wait_for(coro, timeout=TOOL_TIMEOUT_S)
    except asyncio.TimeoutError:
        ev = Evidence(tool=tool, target=target, ok=False, error="timeout")
    except Exception as exc:  # noqa: BLE001 - deliberate: isolate every tool
        log.warning("tool %s failed on %s: %s", tool, target, type(exc).__name__)
        ev = Evidence(tool=tool, target=target, ok=False, error=type(exc).__name__)
    await emit({"type": "check", "status": "done", "tool": tool, "target": target, "evidence": ev.model_dump(mode="json")})
    return ev


async def _instant(tool: str, target: str, ev: Evidence, emit: EventSink) -> Evidence:
    """Report a check that needs no waiting (pure code) in the same shape as the slow ones."""
    await emit({"type": "check", "status": "done", "tool": tool, "target": target, "evidence": ev.model_dump(mode="json")})
    return ev


async def _investigate_url(url: str, claimed: list[str], tools: Tools, emit: EventSink = _noop) -> list[Evidence]:
    start = normalize_url(url)
    out: list[Evidence] = []

    trace = await _guard("redirects", start, tools.redirects(start), emit)
    out.append(trace)
    final = trace.data.get("final_url") or start

    hosts: list[str] = []
    for u in (start, final):
        h = hostname_of(u)
        if h and h not in hosts:
            hosts.append(h)

    jobs: list[Awaitable[Evidence]] = []
    for h in hosts:
        out.append(await _instant("lookalike", h, check_lookalike(h, claimed), emit))  # pure code, cannot fail on the network
        if not is_ip_literal(h):
            jobs.append(_guard("domain_age", registered_domain(h), tools.domain_age(h), emit))
    tls_hosts = [h for h in hosts if not is_ip_literal(h)]
    if urlsplit(final).scheme == "https" and tls_hosts:
        h = hostname_of(final)
        if h and not is_ip_literal(h):
            jobs.append(_guard("tls", h, tools.tls(h), emit))
    out.extend(await asyncio.gather(*jobs))
    return out


async def analyze(
    client: LLMClient,
    *,
    text: str | None = None,
    image: bytes | None = None,
    image_mime: str = "image/png",
    tools: Tools | None = None,
    with_explanation: bool = True,
    with_analyst: bool = True,
    on_event: EventSink | None = None,
) -> Verdict:
    """Run the investigation. on_event receives progress events (see docs in the API) as work happens."""
    tools = tools or Tools()
    emit = on_event or _noop
    await emit({"type": "stage", "stage": "reading"})

    qr_evidence: Evidence | None = None
    if image:
        # local and fast, so it runs first; a screenshot may be nothing but a QR code
        qr_evidence = await _guard("qr", "screenshot", read_qr_codes(image), emit)
    qr_urls: list[str] = list(qr_evidence.data.get("urls", [])) if qr_evidence else []

    try:
        claims: ExtractedClaims = await extract(client, text=text, image=image, image_mime=image_mime)
    except ExtractionError:
        if not qr_urls:
            raise
        claims = ExtractedClaims(claims=["The screenshot contains a QR code and no readable text."])
    if qr_urls:
        claims.urls = qr_urls + [u for u in claims.urls if u.lower() not in {q.lower() for q in qr_urls}]
        claims.qr_urls = qr_urls
    await emit({
        "type": "claims", "links": len(claims.urls[:MAX_URLS]), "phones": len(claims.phone_numbers),
        "emails": len(claims.emails), "sender": claims.claimed_sender, "language": claims.language,
        "degraded": claims.degraded,
    })

    urls = claims.urls[:MAX_URLS]
    # Who the message says it is from. Brands merely mentioned in the body ("Apple gift cards") are not claims.
    claimed = [claims.claimed_sender] if claims.claimed_sender else []
    per_url = await asyncio.gather(*(_investigate_url(u, claimed, tools, emit) for u in urls))

    evidence: list[Evidence] = ([qr_evidence] if qr_evidence else []) + [e for group in per_url for e in group]
    for addr in claims.emails:
        domain = addr.rsplit("@", 1)[-1].lower()
        if domain not in _FREE_MAIL:
            evidence.append(await _instant("lookalike", domain, check_lookalike(domain, []), emit))

    evidence = _dedupe_lookups(evidence)
    evidence.append(await _instant("message_rules", "message", check_message_rules(claims), emit))
    evidence.append(await _instant("ai_tactics", "message", read_tactics(claims), emit))
    await emit({"type": "stage", "stage": "scoring"})
    verdict = score(claims, evidence)
    verdict.evidence_score = verdict.score
    if with_analyst and not claims.degraded:
        await emit({"type": "stage", "stage": "analyst"})
        opinion = await ask_analyst(client, claims, evidence, verdict.score)
        if opinion:
            verdict.analyst = opinion
            verdict = _apply_analyst(verdict, opinion.risk)
    if verdict.verdict != "likely_safe":
        verdict.scam_type = classify(signal_codes(evidence, {r.code for r in verdict.reasons}), claims)
    if with_explanation:
        await emit({"type": "stage", "stage": "explaining"})
        verdict.explanation = await explain(client, verdict)
    return verdict


def _apply_analyst(v: Verdict, analyst_risk: int) -> Verdict:
    """Combine the evidence score with the analyst's risk and re-derive the verdict from the same thresholds."""
    from app.pipeline.scoring import SCAM_AT, SUSPICIOUS_AT

    final = combine(v.score, analyst_risk)
    v.score = final
    if final >= SCAM_AT:
        v.verdict = "scam"
    elif final >= SUSPICIOUS_AT:
        v.verdict = "suspicious"
    else:
        v.verdict = "likely_safe"
    return v


def _dedupe_lookups(evidence: list[Evidence]) -> list[Evidence]:
    seen: set[tuple[str, str]] = set()
    out = []
    for e in evidence:
        if e.tool in ("domain_age", "tls", "lookalike"):
            key = (e.tool, e.data.get("registered_domain") or e.target, tuple(sorted(s.code for s in e.signals)))
            if key in seen:
                continue
            seen.add(key)
        out.append(e)
    return out
