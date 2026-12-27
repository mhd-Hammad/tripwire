"""Evidence tool: manipulation tactics the AI reading step noticed, turned into ordinary signals.

The model only ticks boxes from a fixed list. How much each one counts is decided by the scoring
table, like every other signal, so the model never decides the verdict.
"""

from __future__ import annotations

from app.models import ExtractedClaims
from app.pipeline.evidence import Evidence, Signal

# code, severity, plain-language message
MAP = {
    "impersonates_known_person": ("medium", "The sender pretends to be someone you may trust, such as a boss, relative or official."),
    "unusual_payment_method": ("high", "It asks for money in an untraceable or unusual way."),
    "advance_fee": ("high", "You are asked to pay first in order to receive money, a prize, a job or a loan."),
    "unsolicited_offer": ("low", "It offers a job, prize, investment or relationship you never asked for."),
    "emotional_money_request": ("medium", "It tells an emotional or emergency story that ends in a request for money."),
    "secrecy": ("low", "It asks you not to tell anyone."),
    "urgency_or_threat": ("low", "It pressures you to act at once or threatens you."),
    "requests_sensitive_info": ("high", "It asks for passwords, codes, ID numbers or card and bank details."),
    "moves_to_private_channel": ("low", "It pushes you to a private chat or phone call, away from official channels."),
    "unrealistic_earnings": ("medium", "It promises pay or returns that are too good to be true."),
}


def read_tactics(claims: ExtractedClaims) -> Evidence:
    ev = Evidence(tool="ai_tactics", target="message")
    if claims.degraded:
        ev.ok, ev.error = False, "ai_unavailable"
        return ev
    for name in claims.tactics:
        if name in MAP:
            sev, msg = MAP[name]
            ev.signals.append(Signal(code=f"ai_{name}", severity=sev, message=msg))  # type: ignore[arg-type]
    ev.data = {"tactics": list(claims.tactics)}
    return ev
