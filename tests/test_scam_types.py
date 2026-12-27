import re
from pathlib import Path

import pytest

from app.models import ExtractedClaims
from app.pipeline.analyze import analyze
from app.pipeline.scam_types import TYPES, classify
from tests.test_analyze import Spy, llm


def kind(codes, text="", sender=None, urls=()):
    t = classify(set(codes), ExtractedClaims(transcript=text, claimed_sender=sender, urls=list(urls)))
    return t.id if t else None


@pytest.mark.parametrize(
    "codes,text,sender,urls,expected",
    [
        ({"tech_support_scare"}, "", None, (), "tech_support"),
        ({"remote_access", "pay_gift_card"}, "", None, (), "tech_support"),  # priority: tech support beats gift card
        ({"scan_to_pay", "threat_or_arrest"}, "", None, (), "quishing"),
        ({"qr_code_link", "threat_or_arrest"}, "", None, ("https://x.top",), "quishing"),
        ({"pay_gift_card", "secrecy"}, "", None, (), "gift_card"),
        ({"pay_crypto", "fee_to_release"}, "", None, (), "crypto"),
        ({"impersonates_authority", "threat_or_arrest"}, "", None, (), "government"),
        ({"fee_to_release"}, "Your package is held, pay the fee", None, (), "parcel"),
        ({"fee_to_release"}, "Pay now", "USPS", (), "parcel"),
        ({"too_good_to_be_true", "moves_to_chat_app"}, "", None, (), "fake_job"),
        ({"too_good_to_be_true"}, "Earn $500/day from home", None, (), "fake_job"),
        ({"too_good_to_be_true"}, "You won a gift", None, (), "prize"),
        ({"threat_or_arrest", "sender_domain_mismatch"}, "", "Chase", ("https://chase-secure-login.top",), "account_phishing"),
        ({"brand_in_domain"}, "", None, ("https://secure-paypal.xyz",), "account_phishing"),
        ({"asks_for_secrets"}, "send your PIN", None, (), "credential"),
    ],
)
def test_classification(codes, text, sender, urls, expected):
    assert kind(codes, text, sender, urls) == expected


@pytest.mark.parametrize("codes", [set(), {"urgency"}, {"callback_request", "risky_tld"}, {"domain_young"}])
def test_weak_or_unrelated_signals_get_no_type(codes):
    assert kind(codes) is None


def test_link_based_phishing_needs_an_actual_link():
    assert kind({"threat_or_arrest"}, "", None, ()) is None


def test_phishing_type_is_named_after_the_claimed_brand():
    t = classify({"threat_or_arrest", "sender_domain_mismatch"}, ExtractedClaims(claimed_sender="Wells Fargo", urls=["https://x.top"]))
    assert t.name == "Fake Wells Fargo alert (phishing)"


def test_every_type_has_three_plain_points_and_a_drawing():
    html = (Path(__file__).parent.parent / "app" / "static" / "index.html").read_text()
    for key, (name, how) in TYPES.items():
        assert name and len(how) == 3 and all(len(line) > 30 for line in how)
        assert f'<template id="art-{key}">' in html, key
    assert set(re.findall(r'<template id="art-(\w+)">', html)) == set(TYPES)


async def test_pipeline_attaches_type_only_to_risky_verdicts():
    scam = await analyze(llm(), text="Buy 5 gift cards and send me the codes.", tools=Spy().tools())
    assert scam.scam_type and scam.scam_type.id == "gift_card"
    safe = await analyze(llm(), text="Lunch at noon tomorrow?", tools=Spy().tools())
    assert safe.verdict == "likely_safe" and safe.scam_type is None


async def test_type_survives_when_the_reason_list_is_capped():
    # more than six reasons, the type signal may not be among the displayed ones
    text = "URGENT final notice: you won a lottery. Pay the fee to claim it, keep this secret. Contact us on WhatsApp. Act now within 24 hours or face arrest."
    v = await analyze(llm(), text=text, tools=Spy().tools())
    assert v.scam_type is not None


async def test_report_draft_names_the_type():
    v = await analyze(llm(), text="Buy 5 gift cards and send me the codes.", tools=Spy().tools())
    assert "Gift card payment scam" in v.explanation.report_draft
