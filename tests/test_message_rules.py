import json
from pathlib import Path

import pytest

from app.models import ExtractedClaims, PaymentRequest
from app.pipeline import patterns
from app.pipeline.message_rules import check_message_rules

SAMPLES = {s["id"]: s for s in json.loads((Path(__file__).parent / "samples" / "messages.json").read_text())}


def codes(text: str, **kw) -> set[str]:
    claims = ExtractedClaims(transcript=text, phone_numbers=patterns.find_phone_numbers(text), **kw)
    return {s.code for s in check_message_rules(claims).signals}


@pytest.mark.parametrize(
    "text,code",
    [
        ("Buy 5 Apple gift cards of $100 and send me the codes.", "pay_gift_card"),
        ("Pay the fine with Google Play cards and read me the numbers on the back", "pay_gift_card"),
        ("Scratch the gift card and send the PIN to this number", "pay_gift_card"),
        ("Send 0.05 BTC to unlock your withdrawal.", "pay_crypto"),
        ("Deposit USDT to the wallet address below", "pay_crypto"),
        ("Transfer to 0x52908400098527886E0F7030069857D2E4169EE7 today", "pay_crypto"),
        ("Please wire transfer the fee today", "pay_wire"),
        ("Send the money by Western Union to Mr. Okoro", "pay_wire_service"),
        ("Send $200 through Zelle to this account", "pay_p2p"),
        ("Pay the $1.99 fee to release your package", "fee_to_release"),
        ("A customs clearance fee is required to claim your parcel", "fee_to_release"),
        ("Please confirm your password and card number to continue", "asks_for_secrets"),
        ("Reply with the one-time code we sent you", "asks_for_secrets"),
        ("Send your seed phrase to restore access", "asks_for_secrets"),
        ("Install AnyDesk so our technician can help", "remote_access"),
        ("Virus detected! Call 1-800-555-0199 now.", "tech_support_scare"),
        ("Do not turn off your computer.", "tech_support_scare"),
        ("Do not tell anyone at the bank about this", "secrecy"),
        ("Keep this between us", "secrecy"),
        ("A warrant has been issued for your arrest", "threat_or_arrest"),
        ("Your Chase account is locked.", "threat_or_arrest"),
        ("Your account will be suspended within 24 hours", "urgency"),
        ("Act now, this is your final notice", "urgency"),
        ("Congratulations, you have won a lottery prize", "too_good_to_be_true"),
        ("Earn $500/day from home", "too_good_to_be_true"),
        ("This is the IRS. You owe back taxes.", "impersonates_authority"),
        ("Call +1 415 555 0132 immediately", "callback_request"),
    ],
)
def test_scam_phrases_are_caught(text, code):
    assert code in codes(text)


@pytest.mark.parametrize(
    "text",
    [
        "Your Amazon order #12345 has shipped. Track it in the app.",
        "Happy birthday! Here is a gift card for you, enjoy.",
        "You can buy gift cards in our store for friends and family.",
        "Your verification code is 482913. Do not share it with anyone.",
        "We will never ask for your password or PIN. Never share your one-time code.",
        "Don't share your password with anyone, including our staff.",
        "Reminder: your appointment is tomorrow at 3pm. Reply C to confirm.",
        "Lunch at 12? I will bring the report and we can talk about the crypto project.",
        "The bitcoin price rose today, says the news.",
        "Dinner at 7 tonight? e.g. the Italian place.",
        "Thanks for your payment of $20. Your receipt is attached.",
        "Hi mom, can you send me the wifi password? Also lunch tomorrow?",
        "Transfer complete: you sent $50 to Alex via Zelle.",
        "Chase: A $42.10 purchase at Target was made with your card ending 1234. Not you? Call the number on the back of your card.",
        "Security alert: a new sign-in to your Google Account on a Windows device. If this was you, you don't need to do anything.",
        "Our webinar on cybersecurity and virus protection starts at noon, join online.",
    ],
)
def test_normal_messages_raise_nothing_serious(text):
    assert not (codes(text) - {"urgency", "callback_request"}), codes(text)


def test_each_signal_reported_once_with_excerpt():
    claims = ExtractedClaims(transcript="Buy gift cards. Then buy more gift cards and send the codes. Buy gift cards now.")
    ev = check_message_rules(claims)
    assert [s.code for s in ev.signals].count("pay_gift_card") == 1
    assert "gift card" in ev.data["matches"][0]["excerpt"].lower()


def test_model_extracted_payment_requests_count_for_other_languages():
    claims = ExtractedClaims(
        transcript="Envíe los códigos de las tarjetas ahora",
        payment_requests=[PaymentRequest(method="gift card", detail="codes by message")],
    )
    assert "pay_gift_card" in {s.code for s in check_message_rules(claims).signals}


@pytest.mark.parametrize("number", ["+1 900 555 0100", "1-900-555-0100", "+44 909 879 0000"])
def test_premium_rate_numbers(number):
    claims = ExtractedClaims(transcript="x", phone_numbers=[number])
    assert "premium_rate_number" in {s.code for s in check_message_rules(claims).signals}


def test_normal_number_is_not_premium():
    claims = ExtractedClaims(transcript="x", phone_numbers=["+1 415 555 0132", "+44 20 7946 0958"])
    assert "premium_rate_number" not in {s.code for s in check_message_rules(claims).signals}


@pytest.mark.parametrize(
    "sample,expected",
    [("bank-sms", {"threat_or_arrest", "urgency"}), ("ceo-fraud", {"pay_gift_card"}), ("crypto", {"pay_crypto"}),
     ("tech-support", {"tech_support_scare"}), ("delivery", {"fee_to_release"}), ("job-offer", {"too_good_to_be_true"})],
)
def test_sample_scams(sample, expected):
    assert expected <= codes(SAMPLES[sample]["text"])


@pytest.mark.parametrize("sample", ["legit-mixed", "no-evidence", "trailing-punct"])
def test_sample_legit_messages_are_quiet(sample):
    assert not (codes(SAMPLES[sample]["text"]) - {"urgency", "callback_request"})


def test_empty_message():
    assert codes("") == set()


@pytest.mark.parametrize(
    "text,code",
    [
        ("Send 0.05 BTC to unlock your withdrawal.", "fee_to_release"),
        ("Pay $30 to activate your account and withdraw winnings", "fee_to_release"),
        ("Message me on WhatsApp for the details", "moves_to_chat_app"),
        ("Contact our agent on Telegram", "moves_to_chat_app"),
    ],
)
def test_advance_fee_and_chat_app_rules(text, code):
    assert code in codes(text)


@pytest.mark.parametrize(
    "text,code",
    [
        ("Scan the QR code to pay now", "scan_to_pay"),
        ("Please scan this QR code below to verify your account", "scan_to_pay"),
        ("Pay within 24 hours to avoid a $200 penalty", "threat_or_arrest"),
        ("Your licence suspension will follow", "threat_or_arrest"),
        ("You may be fined for late payment", "threat_or_arrest"),
    ],
)
def test_qr_prompt_and_penalty_threat_rules(text, code):
    assert code in codes(text)


@pytest.mark.parametrize("text", ["Scan the QR code at the entrance to see the menu", "Scan the code on the box to register your warranty later"])
def test_scanning_alone_is_not_a_scam(text):
    assert "scan_to_pay" not in codes(text)


@pytest.mark.parametrize("text", [
    "We noticed scam texts pretending to be from us. Remember: we will never ask you to move money, share your PIN, or install software.",
    "Chase will never ask you to enter your password or give your one-time code to anyone.",
    "Please find the invoice attached. Payment is due within 30 days by bank transfer to the account on the invoice.",
])
def test_warnings_and_invoices_are_not_flagged_high(text):
    from app.pipeline.scoring import weight_of
    found = codes(text)
    assert "asks_for_secrets" not in found and "pay_wire_service" not in found
    assert all(weight_of(c, "medium") < 35 for c in found)


def test_a_scam_that_starts_with_dont_still_counts():
    assert "asks_for_secrets" in codes("Don't wait, send your password now to keep your account")


def test_bank_transfer_is_medium_but_money_transfer_services_are_high():
    from app.pipeline.message_rules import RULES
    sev = {r.code: r.severity for r in RULES}
    assert sev["pay_wire"] == "medium" and sev["pay_wire_service"] == "high"


@pytest.mark.parametrize("text", [
    "The IRS never demands payment by gift card. Pay at https://www.irs.gov/payments.",
    "We do not accept payment with gift cards.",
    "Your bank will never require you to buy gift cards.",
])
def test_statements_that_a_real_organisation_does_not_take_gift_cards_are_not_flagged(text):
    assert "pay_gift_card" not in codes(text)


def test_real_gift_card_demands_are_still_caught_after_that_fix():
    for text in ("Pay the $900 fine with Apple gift cards and read me the numbers.", "Buy 5 gift cards and send me the codes."):
        assert "pay_gift_card" in codes(text)
