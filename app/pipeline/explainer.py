"""Step 7: explain the verdict in plain language, say what to do, and draft a scam report.

The verdict is already final. The model may only rephrase the findings it is given:
  - it never sees the original message text (so a message cannot instruct it)
  - it cannot change the verdict, the score or the safety steps
  - its output is checked, and anything unusable is replaced by a fixed template
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone

from app.llm import LLMClient, LLMError
from app.data.brands import display_name
from app.models import Explanation, Verdict
from app.pipeline.lookalike import resolve_brand

log = logging.getLogger("tripwire.explainer")

HEADLINES = {
    "scam": "This looks like a scam",
    "suspicious": "This message looks suspicious",
    "likely_safe": "No clear signs of a scam were found",
}

_URL_LIKE = re.compile(r"(?:https?://|www\.|\b[a-z0-9-]+\.(?:com|net|org|top|xyz|info|io|co|me)\b)", re.IGNORECASE)
_CONTRADICTS_SCAM = re.compile(r"\b(?:is|looks|seems|appears)(?: to be)? (?:perfectly |completely |totally )?(?:safe|legitimate|genuine|fine|real)\b", re.IGNORECASE)
_OVERCLAIMS_SAFE = re.compile(r"\b(?:100%|guarantee\w*|completely safe|definitely safe|is safe|to be safe|is legitimate|is genuine)\b", re.IGNORECASE)
MAX_SUMMARY = 600
MAX_STEP = 220
MAX_EXTRA_STEPS = 2
MAX_STEPS = 7

REPORT_STEP = (
    "Report it: forward scam texts to 7726 (SPAM) and send phishing emails to reportphishing@apwg.org. "
    "In the US you can also file at reportfraud.ftc.gov; in the UK, forward emails to report@phishing.gov.uk."
)


def template_summary(v: Verdict) -> str:
    reasons = [r.message.rstrip(".") for r in v.reasons[:3]]
    if v.verdict == "likely_safe":
        text = "We checked the message and its links and found no clear signs of a scam."
    elif not reasons:
        text = "Some details of this message could not be verified."
    else:
        lead = "This is very likely a scam." if v.verdict == "scam" else "Several things about this message are suspicious."
        text = lead + " " + ". ".join(reasons) + "."
    if v.caveats:
        text += " Note: " + v.caveats[0]
    return text[:MAX_SUMMARY]


def safety_steps(v: Verdict) -> list[str]:
    codes = {r.code for r in v.reasons}
    steps: list[str] = []
    if v.verdict == "likely_safe":
        steps.append("Still be careful: never share passwords, codes or card details because of a message.")
        return steps
    steps.append("Do not click the links, call the numbers in the message, or reply to it.")
    if codes & {"pay_gift_card", "pay_crypto", "pay_wire", "pay_p2p", "fee_to_release"}:
        steps.append("Do not send any payment. If you already paid, contact your bank or the payment service right away and report it.")
    if "asks_for_secrets" in codes:
        steps.append("If you shared a password, code or card number, change that password and call your bank now.")
    if "remote_access" in codes or "tech_support_scare" in codes:
        steps.append("If you let someone connect to your device, uninstall the remote tool, turn off the internet connection and ask someone you trust for help.")
    brand = resolve_brand(v.claims.claimed_sender) if v.claims.claimed_sender else None
    if brand:
        steps.append(f"To check if there is a real problem, contact {display_name(brand)} using the phone number or website on your card, bill or official app, not the ones in this message.")
    else:
        steps.append("If it claims to be from a company or person you know, contact them using details you already have.")
    steps.append(REPORT_STEP)
    return steps


def report_draft(v: Verdict, now: datetime | None = None) -> str:
    c = v.claims
    when = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"Scam report drafted {when}",
        f"Assessment: {HEADLINES[v.verdict]} (risk score {v.score}/100, tool: Tripwire)",
        f"Claimed sender: {c.claimed_sender or 'not stated'}",
    ]
    if v.scam_type:
        lines.append(f"Type of scam it resembles: {v.scam_type.name}")
    if c.urls:
        lines.append("Links in the message: " + ", ".join(c.urls[:10]))
    if c.phone_numbers:
        lines.append("Phone numbers: " + ", ".join(c.phone_numbers[:10]))
    if c.emails:
        lines.append("Email addresses: " + ", ".join(c.emails[:10]))
    if c.payment_requests:
        lines.append("Payment requested via: " + ", ".join(p.method for p in c.payment_requests[:5]))
    if v.reasons:
        lines.append("Why it looks fraudulent:")
        lines += [f"- {r.message}" for r in v.reasons]
    if c.transcript:
        lines += ["", "Message text:", c.transcript[:1000]]
    lines += ["", "I did not click any links or send any money." if v.verdict != "likely_safe" else ""]
    return "\n".join(lines).strip()


def _prompt(v: Verdict) -> str:
    facts = {
        "verdict": v.verdict,
        "risk_score": v.score,
        "findings": [r.message for r in v.reasons],
        "limits": v.caveats,
        "reply_language": v.claims.language if v.claims.language != "unknown" else "English",
    }
    return (
        "You write the explanation shown to a non-technical person who asked whether a message is a scam. "
        "A separate system already decided the verdict. Do not change it or doubt it.\n"
        "Use only the findings below. Do not add facts, do not mention links or web addresses, do not give legal or financial advice.\n"
        "Write in the language named in reply_language. Plain, calm words. No jargon.\n"
        "Never call a message safe or guaranteed. For a clean result say only that no clear warning signs were found.\n"
        'Return one JSON object: {"summary": "2 to 4 short sentences naming the strongest findings", '
        '"extra_steps": ["up to 3 short, specific safety actions that follow from the findings"]}\n\n'
        f"FINDINGS:\n{json.dumps(facts, ensure_ascii=False)}"
    )


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z]{3,}", text.lower()))


def _near_duplicate(step: str, existing: list[str]) -> bool:
    a = _words(step)
    for other in existing:
        b = _words(other)
        if a and b and len(a & b) / min(len(a), len(b)) >= 0.4:
            return True
    return False


def _consistent(summary: str, verdict: str) -> bool:
    """Reject a model summary that contradicts, or overstates, the verdict it was given."""
    if verdict == "likely_safe":
        return not _OVERCLAIMS_SAFE.search(summary)
    return not _CONTRADICTS_SCAM.search(summary)


def _clean(text: object, limit: int) -> str | None:
    if not isinstance(text, str):
        return None
    text = re.sub(r"\s+", " ", text).strip()
    if not text or _URL_LIKE.search(text):
        return None  # the model must not introduce links
    return text[:limit]


async def explain(client: LLMClient, v: Verdict) -> Explanation:
    steps = safety_steps(v)
    summary = template_summary(v)
    source = "template"

    try:
        res = await client.generate(_prompt(v))
        raw = res.text
        data = json.loads(raw[raw.find("{"): raw.rfind("}") + 1])
        model_summary = _clean(data.get("summary"), MAX_SUMMARY)
        if model_summary and not _consistent(model_summary, v.verdict):
            log.warning("model summary contradicted the verdict; using template")
            model_summary = None
        if model_summary:
            summary, source = model_summary, "model"
            extra = data.get("extra_steps")
            if isinstance(extra, list) and v.verdict != "likely_safe":  # a clean result needs no extra advice
                added = 0
                for item in extra[:10]:
                    step = _clean(item, MAX_STEP)
                    if step and not _near_duplicate(step, steps):
                        steps.insert(max(len(steps) - 1, 0), step)  # keep the report step last
                        added += 1
                        if added == MAX_EXTRA_STEPS:
                            break
    except (LLMError, ValueError, TypeError) as exc:
        log.warning("explainer fell back to template: %s", exc)

    return Explanation(
        headline=HEADLINES[v.verdict],
        summary=summary,
        steps=steps[:MAX_STEPS],
        report_draft=report_draft(v),
        source=source,  # type: ignore[arg-type]
    )
