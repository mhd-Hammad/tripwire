"""Evidence tool: scam patterns in the message text itself, from fixed rules (no LLM, no network).

Covers payment demands that are hard to trace, requests for secrets, scare tactics,
pressure and bait. English patterns only: for other languages the extractor's
payment_requests field still feeds the payment rules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.models import ExtractedClaims
from app.pipeline.evidence import Evidence, Signal

_NEG = re.compile(r"(?:do not|don't|dont|never|won't|will not|should not|shouldn't|not)\W+(?:(?:ever|really|also|please|ask|you|to|be)\W+){0,3}$", re.IGNORECASE)


# "we will never ask you to move money, share your PIN": a warning, even with words in between
_NEG_ASK = re.compile(r"\b(?:never|do not|don't|dont|won't|will not|should not|shouldn't)\b\W+(?:\w+\W+){0,2}?(?:ask|request|share|give|send|provide|disclose|tell|reveal|enter|demand|require|accept|take|want)(?:s|es)?\b", re.IGNORECASE)


def _warns_against(text: str, start: int) -> bool:
    """True when the sentence leading up to a match is a warning about the behaviour."""
    sentence_start = max(text.rfind(ch, 0, start) for ch in ".!?\n") + 1
    return bool(_NEG.search(text[max(start - 25, 0): start]) or _NEG_ASK.search(text[sentence_start:start]))


@dataclass(frozen=True)
class Rule:
    code: str
    severity: str
    message: str
    pattern: re.Pattern[str]
    negatable: bool = False  # skip when the text is warning AGAINST the behaviour ("never share your PIN")


def _r(code: str, severity: str, message: str, pattern: str, negatable: bool = False) -> Rule:
    return Rule(code, severity, message, re.compile(pattern, re.IGNORECASE | re.DOTALL), negatable)


_SENSITIVE = (
    r"(?:(?<!wifi )(?<!wi-fi )(?<!wi-fi network )password|passcode|(?:\w+[- ])?digit (?:code|number|pin)|pass code|pin(?: code| number)?|otp|one[- ]time (?:code|password|passcode)|"
    r"(?:verification|security|confirmation|authentication) code|cvv|cvc|ssn|social security(?: number)?|"
    r"card (?:number|details|info\w*)|account number|routing number|seed phrase|recovery phrase|secret phrase|"
    r"private key|log ?in (?:details|credentials|info\w*)|credentials)"
)
_CRYPTO = r"(?:bitcoin|btc|ethereum|eth|usdt|tether|litecoin|crypto(?:currency)?|bitcoin atm)"
_PAY_VERB = r"(?:buy|purchase|pay|paid|send|transfer|deposit|wire|get|load|invest|scratch|read|share|provide|forward)"

RULES: list[Rule] = [
    _r("pay_gift_card", "high", "It asks for payment or codes from gift cards, which scammers favor because they cannot be traced or reversed.",
       r"\b(?:pay|paid|payment)\b[^.!?\n]{0,60}\b(?:with|using|in|via|by)\b[^.!?\n]{0,15}\b(?:gift ?cards?|itunes cards?|google play cards?|steam cards?|prepaid cards?)\b"
       r"|\b(?:gift ?cards?|itunes cards?|google play cards?|steam cards?|prepaid cards?)\b[^.!?\n]{0,60}\b(?:codes?|pins?|serial|numbers?|photos?|pictures?|back of)\b"
       r"|\b(?:buy|purchase|get|load)\b[^.!?\n]{0,40}\b(?:gift ?cards?|prepaid cards?)\b[^.!?\n]{0,40}\b(?:and|then)\b[^.!?\n]{0,20}\b(?:send|read|share|provide|give|forward|scratch|text|email)\b", negatable=True),
    _r("pay_crypto", "high", "It asks for payment in cryptocurrency, which cannot be reversed.",
       rf"\b{_PAY_VERB}\b[^.!?\n]{{0,60}}\b{_CRYPTO}\b|\b{_CRYPTO}\b[^.!?\n]{{0,40}}\b(?:wallet|address|atm|deposit|payment)\b"
       r"|\b(?:bc1[a-z0-9]{25,60}|0x[a-f0-9]{40})\b"),
    _r("pay_wire_service", "high", "It asks you to pay through a money-transfer service, which is hard to recover.",
       r"\b(?:western union|moneygram)\b"),
    _r("pay_wire", "medium", "It asks for a wire or bank transfer, which is hard to recover once sent.",
       r"\b(?:wire (?:transfer|the|money|funds)|bank transfer|remittance)\b"),
    _r("pay_p2p", "medium", "It asks you to pay a person through a peer-to-peer app.",
       rf"\b(?:send|pay)\b[^.!?\n]{{0,40}}\b(?:zelle|cash ?app|venmo|paypal\.me)\b|\b(?:zelle|cash ?app|venmo)\b[^.!?\n]{{0,30}}\b(?:me|us|to)\b"),
    _r("fee_to_release", "medium", "It asks for a small fee to release a package, prize or account.",
       r"\b(?:pay|fee|charge|deposit|cost)\b[^.!?\n]{0,50}\b(?:release|claim|unlock|redeliver\w*|customs|clearance|processing|your (?:prize|winnings|package|parcel))\b"
       r"|\b(?:release|claim|unlock|redeliver\w*)\b[^.!?\n]{0,40}\b(?:fee|payment|deposit)\b"
       r"|\b(?:send|pay|deposit|transfer)\b[^.!?\n]{0,50}\bto (?:unlock|release|claim|withdraw|activate)\b"),
    _r("moves_to_chat_app", "medium", "It pushes you to continue on a private chat app, away from any official channel.",
       r"\b(?:whatsapp|telegram|signal app|wechat|text me on|message me on|dm me)\b"),
    _r("asks_for_secrets", "high", "It asks you to hand over a password, code, PIN or card detail. Real companies do not.",
       rf"\b(?:enter|send|share|provide|confirm|verify|reply with|give|read out|read me|read us|read back|tell us|tell me|submit|update)\b[^.!?\n]{{0,40}}\b{_SENSITIVE}\b", negatable=True),
    _r("remote_access", "high", "It asks you to install or allow remote-control software, which gives the caller full access to your device.",
       r"\b(?:anydesk|teamviewer|ultraviewer|quick ?support|ammyy|logmein|remote (?:access|session|desktop|support))\b"),
    _r("tech_support_scare", "high", "It uses a fake virus or hacking alert to push you to call, a classic tech-support scam.",
       r"\b(?:virus|malware|trojan|infected|hacked|compromised|security breach)\b[^\n]{0,80}\b(?:call|contact|dial|toll[- ]free)\b"
       r"|\b(?:do not|don't|dont)\b[^.!?\n]{0,15}\b(?:turn off|shut ?down|restart|close)\b[^.!?\n]{0,30}\b(?:computer|pc|device|browser|window)\b"),
    _r("secrecy", "medium", "It tells you to keep this secret from family, your bank or the police.",
       r"\b(?:do not|don't|dont|never)\b[^.!?\n]{0,20}\b(?:tell|inform|speak|talk)\b[^.!?\n]{0,30}\b(?:family|friends|bank|police|staff|(?:anyone|anybody) (?:about|at|in))\b"
       r"|\bkeep (?:this|it) (?:a )?(?:secret|confidential|between us)\b"),
    _r("scan_to_pay", "medium", "It tells you to scan a QR code to pay or log in, a common way to hide a fake website.",
       r"\bscan\b[^.!?\n]{0,25}\b(?:qr|code)\b[^.!?\n]{0,40}\b(?:pay|payment|verify|claim|log ?in|confirm|unlock|refund)\b"),
    _r("threat_or_arrest", "medium", "It threatens arrest, legal action, penalties or loss of your account.",
       r"\b(?:arrest\w*|warrant|lawsuit|legal action|prosecut\w*|deport\w*|court (?:order|date)|"
       r"avoid (?:a |an |the )?(?:\$?\d+ )?(?:penalty|late fee|fine|additional fees?)|(?:license|licence) suspension|(?:will|may) be (?:fined|charged|penali[sz]ed)|your (?:\w+ ){0,2}(?:account|card|access) (?:has been|will be|is|was) (?:suspended|locked|blocked|closed|terminated|limited|restricted|frozen|disabled))\b"),
    _r("urgency", "low", "It pressures you to act immediately.",
       r"\b(?:within (?:the next )?\d+ ?(?:hours?|hrs?|minutes?|mins?)|immediately|right away|asap|last chance|final (?:notice|warning|reminder)|expires? (?:today|tonight|soon|in)|act now|urgent(?:ly)?|without delay)\b"),
    _r("too_good_to_be_true", "medium", "It promises a prize, windfall or easy money you did not ask for.",
       r"\b(?:you(?:'ve| have)? (?:won|been selected)|congratulations[^.!?\n]{0,40}(?:won|winner|selected)|lottery|inheritance|claim your (?:prize|reward|gift)|"
       r"earn \$?\d[\d,]*(?:\+)?(?: ?(?:/|per|a) ?(?:day|hour|week))|work from home[^.!?\n]{0,30}\$\d)\b"),
    _r("impersonates_authority", "low", "It claims to come from a government agency or law enforcement.",
       r"\b(?:irs|internal revenue|fbi|police department|social security administration|customs and border|interpol|homeland security|medicare)\b"),
    _r("callback_request", "low", "It pushes you to phone a number instead of using an official channel.",
       r"\b(?:call|dial|phone|contact)\b[^.!?\n]{0,30}(?:\+?\d[\d\s().-]{6,}|now|immediately|us|support|this number)"),
]

_PREMIUM_RATE = re.compile(r"^\+?(?:1[\s.-]?\(?900|44[\s.-]?\(?0?\)?9\d{2}|0?900|09\d{2})")


def _excerpt(text: str, start: int, end: int) -> str:
    s, e = max(start - 20, 0), min(end + 20, len(text))
    return re.sub(r"\s+", " ", text[s:e]).strip()[:140]


def check_message_rules(claims: ExtractedClaims) -> Evidence:
    ev = Evidence(tool="message_rules", target="message")
    # the model-extracted payment demands count too, so non-English messages still register
    haystack = "\n".join(
        [claims.transcript] + [f"pay {p.method} {p.detail}" for p in claims.payment_requests]
    )
    haystack = re.sub(r"(?<=\d)\.(?=\d)", ",", haystack)  # 0.05 or $1.99 must not look like a sentence end
    seen: set[str] = set()
    matches: list[dict] = []

    for rule in RULES:
        for m in rule.pattern.finditer(haystack):
            if rule.negatable and _warns_against(haystack, m.start()):
                continue
            if rule.code not in seen:
                seen.add(rule.code)
                ev.signals.append(Signal(code=rule.code, severity=rule.severity, message=rule.message))  # type: ignore[arg-type]
                matches.append({"code": rule.code, "excerpt": _excerpt(haystack, m.start(), m.end())})
            break

    for number in claims.phone_numbers:
        if _PREMIUM_RATE.match(re.sub(r"[^\d+]", "", number)) and "premium_rate_number" not in seen:
            seen.add("premium_rate_number")
            ev.signals.append(Signal(code="premium_rate_number", severity="medium", message=f"{number} looks like a premium-rate number that can charge you per minute."))
            matches.append({"code": "premium_rate_number", "excerpt": number})

    ev.data = {"matches": matches}
    return ev
