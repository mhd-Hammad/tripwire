"""Step 6: combine every signal into a risk score and a verdict. Plain code, no LLM.

Each signal carries a weight (its own estimate of how strongly it points to a scam). Weights are
combined as independent evidence, so several weak signals add up but never exceed 100:
    score = 100 * (1 - product(1 - weight/100))
The verdict never comes from a model's opinion, and every point traces back to a named signal.
"""

from __future__ import annotations

from app.models import ExtractedClaims, Reason, Verdict
from app.pipeline.evidence import Evidence

SCAM_AT = 70
SUSPICIOUS_AT = 35

SEVERITY_WEIGHT = {"info": 0, "low": 5, "medium": 15, "high": 30}

# Signals whose strength differs from their severity label.
WEIGHTS: dict[str, int] = {
    # tactics noticed by the AI reading step (fixed list; the scoring table decides how much each counts)
    "ai_unusual_payment_method": 35, "ai_advance_fee": 40, "ai_requests_sensitive_info": 35, "ai_emotional_money_request": 25,
    "ai_impersonates_known_person": 15, "ai_unrealistic_earnings": 20, "ai_unsolicited_offer": 10, "ai_secrecy": 8,
    "ai_urgency_or_threat": 6, "ai_moves_to_private_channel": 10,
    # what the message asks for
    "pay_gift_card": 70, "pay_crypto": 60, "pay_wire": 20, "pay_wire_service": 50, "pay_p2p": 20, "fee_to_release": 20,
    "asks_for_secrets": 50, "remote_access": 55, "tech_support_scare": 70, "secrecy": 20,
    "threat_or_arrest": 15, "urgency": 5, "too_good_to_be_true": 20, "impersonates_authority": 8,
    "callback_request": 5, "premium_rate_number": 20, "moves_to_chat_app": 15, "scan_to_pay": 25,
    # who the link pretends to be
    "sender_domain_mismatch": 50, "lookalike_spelling": 60, "mixed_scripts": 65, "lookalike_letters": 60,
    "brand_in_subdomain": 60, "typosquat": 30, "brand_in_domain": 25, "risky_tld": 8, "deep_subdomains": 8,
    "hyphen_heavy": 8,
    # how new the site is
    "domain_very_new": 30, "domain_new": 18, "domain_young": 6,
    # certificate
    "tls_self_signed": 30, "tls_name_mismatch": 45, "tls_expired": 15, "tls_untrusted": 20, "tls_cert_brand_new": 5,
    # where the link really goes
    "private_target": 60, "ip_literal_host": 25, "punycode_host": 20, "link_shortener": 5, "many_redirects": 8,
    "too_many_redirects": 20, "no_https": 8, "unreachable": 5, "domain_not_found": 8, "qr_code_link": 10, "bad_scheme": 20, "odd_port": 20,
}

MAX_REASONS = 6

# Pairs of facts that are worse together than apart: (trigger code, link or contact needed, weight, code, message)
COMBOS = [
    ("too_good_to_be_true", 25, "bait_with_contact",
     "A prize or easy-money promise comes with a link or contact to follow up on, the usual way these scams hook victims."),
    ("threat_or_arrest", 20, "threat_with_link",
     "A threat about your account comes with a link or number to 'fix' it."),
]


def weight_of(code: str, severity: str) -> int:
    return WEIGHTS.get(code, SEVERITY_WEIGHT.get(severity, 0))


def combine(weights: list[int]) -> int:
    remaining = 1.0
    for w in weights:
        remaining *= 1 - min(max(w, 0), 100) / 100
    return round(100 * (1 - remaining))


def _link_checks_ok(evidence: list[Evidence]) -> bool:
    return any(e.ok for e in evidence if e.tool in ("redirects", "domain_age", "tls"))


def score(claims: ExtractedClaims, evidence: list[Evidence]) -> Verdict:
    reasons: list[Reason] = []
    seen: set[tuple[str, str]] = set()
    for ev in evidence:
        for sig in ev.signals:
            key = (sig.code, sig.message)
            if key in seen:
                continue
            seen.add(key)
            w = weight_of(sig.code, sig.severity)
            reasons.append(Reason(code=sig.code, severity=sig.severity, message=sig.message, weight=w, tool=ev.tool, target=ev.target))

    has_follow_up = bool(claims.urls or claims.phone_numbers or claims.emails)
    present = {r.code for r in reasons}
    for trigger, weight, code, message in COMBOS:
        if trigger in present and has_follow_up:
            reasons.append(Reason(code=code, severity="medium", message=message, weight=weight, tool="combination", target=""))

    # The same signal code from several links counts once, at its highest weight.
    best: dict[str, int] = {}
    for r in reasons:
        best[r.code] = max(best.get(r.code, 0), r.weight)
    total = combine(list(best.values()))

    reasons.sort(key=lambda r: r.weight, reverse=True)
    one_per_code: list[Reason] = []
    for r in reasons:
        if r.weight > 0 and r.code not in {x.code for x in one_per_code}:
            one_per_code.append(r)  # the same finding on two links is listed once, strongest first
    shown = one_per_code[:MAX_REASONS]

    caveats: list[str] = []
    if claims.degraded:
        caveats.append("The AI reading step was unavailable, so brand and sender checks used only text patterns.")
    unverified = bool(claims.urls) and not _link_checks_ok(evidence)
    if unverified:
        caveats.append("The links in this message could not be checked, so their safety is unknown.")
    failed_age = [e for e in evidence if e.tool == "domain_age" and not e.ok and e.error == "no_rdap_data"]
    if failed_age:
        caveats.append("Registration age could not be found for some website names.")

    if total >= SCAM_AT:
        verdict = "scam"
    elif total >= SUSPICIOUS_AT:
        verdict = "suspicious"
    elif unverified:
        verdict = "suspicious"  # fail closed: never call it safe when the links could not be checked
        total = max(total, SUSPICIOUS_AT)
    else:
        verdict = "likely_safe"

    if verdict != "scam" and (claims.degraded or unverified):
        confidence = "low"  # a scam verdict stands on the message itself even if a link could not be opened
    elif total >= SCAM_AT + 10 or total <= 10:
        confidence = "high"
    else:
        confidence = "medium"

    return Verdict(
        verdict=verdict, score=total, confidence=confidence, reasons=shown, caveats=caveats,
        claims=claims, evidence=evidence,
    )
