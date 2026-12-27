"""Name the kind of scam a message looks like and explain how that scam works.

Chosen by fixed rules from the signals already found, never by a model, so the label always
agrees with the evidence shown. The explanations are general knowledge about each scam family.
"""

from __future__ import annotations

import re

from app.data.brands import display_name
from app.models import ExtractedClaims, ScamType
from app.pipeline.evidence import Evidence
from app.pipeline.lookalike import resolve_brand

TYPES: dict[str, tuple[str, list[str]]] = {
    "tech_support": (
        "Tech support scam",
        [
            "A pop-up or message claims your device has a virus and shows a phone number to call.",
            "The \"technician\" asks you to install remote-access software or to pay for a fix.",
            "With remote access they can see your accounts and move your money. Real companies do not cold-call you or put phone numbers in virus warnings.",
        ],
    ),
    "quishing": (
        "QR code phishing (\"quishing\")",
        [
            "A QR code replaces the link, so neither you nor a spam filter can see where it leads.",
            "Scanning it opens a fake payment or login page on your phone.",
            "Be wary of QR codes on unexpected notes, parking tickets or messages that ask you to pay or log in.",
        ],
    ),
    "gift_card": (
        "Gift card payment scam",
        [
            "The scammer pretends to be someone you trust, such as a boss, relative or official, and invents an urgent need.",
            "They ask you to buy gift cards and send the numbers, because gift card codes are spent instantly and cannot be traced or reversed.",
            "Once you read out the codes the money is gone. No real business or agency demands payment in gift cards.",
        ],
    ),
    "crypto": (
        "Cryptocurrency payment scam",
        [
            "You are asked to pay, or to pay an \"unlock\" or \"release\" fee, in cryptocurrency.",
            "Crypto transfers cannot be reversed and the wallets are anonymous.",
            "The promised payout or profit is the hook. It never arrives, and the scammer often asks for more.",
        ],
    ),
    "government": (
        "Government impersonation",
        [
            "The message claims to come from a tax, police or benefits agency.",
            "It threatens arrest, fines or loss of benefits unless you pay or give details immediately.",
            "Real agencies contact you by official letter and never demand payment by gift card, crypto or a text link.",
        ],
    ),
    "parcel": (
        "Parcel or delivery fee scam",
        [
            "A message says a package is held or undeliverable and asks for a small fee.",
            "The payment page collects your full card details, not just the fee.",
            "Real carriers do not ask for card details through a link in a text. Track the parcel on the carrier's own app or website.",
        ],
    ),
    "fake_job": (
        "Fake job offer",
        [
            "An easy, well-paid job appears out of nowhere, often with a contact on a chat app.",
            "Soon you are asked for a fee, for personal documents or bank access, or to move money for \"the company\".",
            "No pay arrives, and your details can be used for further fraud.",
        ],
    ),
    "prize": (
        "Too-good-to-be-true offer",
        [
            "You are told you won a prize or windfall you never entered for.",
            "To collect it you must click a link, pay a fee or hand over personal details.",
            "The reward does not exist. The goal is your money or your information.",
        ],
    ),
    "advance_fee": (
        "Advance-fee scam",
        [
            "You are promised a large sum, loan, inheritance or job, but first you must pay a fee or send your details.",
            "Each fee is followed by another one: taxes, courier costs, legal papers.",
            "Money that is really yours never requires you to pay first. The payout does not exist.",
        ],
    ),
    "emotional": (
        "Romance or emergency money scam",
        [
            "Someone builds a quick emotional bond or tells an urgent story: stranded, sick, overseas, in trouble.",
            "They ask for money by an untraceable route and ask you to keep it private.",
            "The story is invented. Talk to a trusted person before sending anything, and never pay someone you have not met.",
        ],
    ),
    "account_phishing": (
        "Fake account alert (phishing)",
        [
            "The message says there is a problem with your account and sets a short deadline.",
            "Its link leads to a copy of the real login page on a look-alike website.",
            "Whatever you type, such as passwords and codes, goes to the scammer, who then signs in as you.",
        ],
    ),
    "credential": (
        "Request for your secrets",
        [
            "The message asks you to send or confirm a password, code, PIN or card detail.",
            "Scammers use these to log in, reset your accounts or approve payments in your name.",
            "Real companies never ask for these by message or phone. A one-time code is for you alone.",
        ],
    ),
}

_PARCEL_WORDS = re.compile(r"\b(?:parcel|package|delivery|deliver\w*|courier|shipment|customs|redeliver\w*)\b", re.IGNORECASE)
_JOB_WORDS = re.compile(r"\b(?:job|hiring|vacancy|salary|earn \$?\d|work from home|part[- ]time|per (?:day|hour|week))", re.IGNORECASE)
_CARRIERS = {"usps", "ups", "fedex", "dhl"}


def signal_codes(evidence: list[Evidence], extra: set[str] = frozenset()) -> set[str]:
    return {s.code for e in evidence for s in e.signals} | set(extra)


def classify(codes: set[str], claims: ExtractedClaims) -> ScamType | None:
    text = claims.transcript or ""
    brand = resolve_brand(claims.claimed_sender) if claims.claimed_sender else None
    has_link = bool(claims.urls)

    def has(*c: str) -> bool:
        return any(x in codes for x in c)

    kind: str | None = None
    if has("tech_support_scare", "remote_access"):
        kind = "tech_support"
    elif has("scan_to_pay") or (has("qr_code_link") and has("threat_or_arrest", "urgency", "fee_to_release", "sender_domain_mismatch", "lookalike_spelling", "brand_in_domain")):
        kind = "quishing"
    elif has("pay_gift_card"):
        kind = "gift_card"
    elif has("ai_unusual_payment_method") and has("ai_impersonates_known_person") and "gift" in text.lower():
        kind = "gift_card"
    elif has("pay_crypto"):
        kind = "crypto"
    elif has("impersonates_authority") and has("threat_or_arrest", "pay_wire", "pay_p2p", "fee_to_release", "urgency"):
        kind = "government"
    elif has("fee_to_release") and (brand in _CARRIERS or _PARCEL_WORDS.search(text)):
        kind = "parcel"
    elif has("too_good_to_be_true", "ai_unrealistic_earnings", "ai_advance_fee", "ai_unsolicited_offer") and (has("moves_to_chat_app", "ai_moves_to_private_channel") or _JOB_WORDS.search(text)) and not has("ai_emotional_money_request"):
        kind = "fake_job"
    elif has("too_good_to_be_true"):
        kind = "prize"
    elif has("ai_advance_fee"):
        kind = "advance_fee"
    elif has("ai_emotional_money_request"):
        kind = "emotional"
    elif has_link and has("threat_or_arrest", "sender_domain_mismatch", "lookalike_spelling", "mixed_scripts", "lookalike_letters", "brand_in_subdomain", "brand_in_domain", "typosquat"):
        kind = "account_phishing"
    elif has("asks_for_secrets", "ai_requests_sensitive_info"):
        kind = "credential"

    if kind is None:
        return None
    name, how = TYPES[kind]
    if kind == "account_phishing" and brand:
        name = f"Fake {display_name(brand)} alert (phishing)"
    return ScamType(id=kind, name=name, how_it_works=how)
