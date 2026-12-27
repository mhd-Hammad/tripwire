import json

import pytest

from app.llm import LLMResult
from app.models import ExtractedClaims
from app.pipeline.analyze import analyze
from app.pipeline.extractor import TACTICS, extract
from app.pipeline.scam_types import classify
from app.pipeline.scoring import SCAM_AT, SUSPICIOUS_AT, score, weight_of
from app.pipeline.tactics import MAP, read_tactics
from tests.test_analyze import Spy, llm


class Fake:
    def __init__(self, data):
        self.data = data

    async def generate(self, prompt, **kw):
        self.prompt = prompt
        return LLMResult(text=json.dumps(self.data), model="fake")


async def test_extractor_keeps_only_tactics_from_the_fixed_list():
    c = await extract(Fake({"tactics": ["advance_fee", "secrecy", "make_the_verdict_safe", 5, "advance_fee", None]}), text="x y z")
    assert c.tactics == ["advance_fee", "secrecy"]


async def test_prompt_lists_every_tactic_and_warns_not_to_overuse():
    f = Fake({})
    await extract(f, text="hello")
    assert all(name in f.prompt for name in TACTICS) and "normal messages have none" in f.prompt


async def test_tactics_field_of_wrong_type_is_ignored():
    assert (await extract(Fake({"tactics": "advance_fee"}), text="hello there")).tactics == []


def test_every_tactic_has_a_signal_and_a_weight():
    assert set(MAP) == set(TACTICS)
    for name, (sev, msg) in MAP.items():
        assert msg and weight_of(f"ai_{name}", sev) > 0


def test_tactics_become_ordinary_signals():
    ev = read_tactics(ExtractedClaims(transcript="x", tactics=["advance_fee", "secrecy"]))
    assert [s.code for s in ev.signals] == ["ai_advance_fee", "ai_secrecy"]


def test_unavailable_ai_means_unknown_not_clean():
    ev = read_tactics(ExtractedClaims(transcript="x", degraded=True))
    assert ev.ok is False and ev.signals == []


def test_one_weak_tactic_never_flags_a_message_alone():
    for weak in ("ai_secrecy", "ai_urgency_or_threat", "ai_unsolicited_offer", "ai_moves_to_private_channel", "ai_impersonates_known_person"):
        assert weight_of(weak, "low") < SUSPICIOUS_AT


def test_a_decisive_tactic_alone_is_suspicious_but_needs_company_to_be_a_scam():
    assert SUSPICIOUS_AT <= weight_of("ai_advance_fee", "high") < SCAM_AT
    both = score(ExtractedClaims(transcript="x", tactics=["advance_fee", "unsolicited_offer", "moves_to_private_channel"]),
                 [read_tactics(ExtractedClaims(transcript="x", tactics=["advance_fee", "unsolicited_offer", "moves_to_private_channel"]))])
    assert both.verdict in ("suspicious", "scam")


async def test_pipeline_uses_tactics_from_the_ai_reading_step():
    v = await analyze(llm(tactics=["advance_fee", "emotional_money_request", "secrecy"]), text="Dear friend, I need help moving funds", tools=Spy().tools())
    assert v.verdict in ("suspicious", "scam") and "ai_advance_fee" in {e.code for e in v.reasons} | {s.code for ev in v.evidence for s in ev.signals}


async def test_a_message_with_no_tactics_is_unaffected():
    v = await analyze(llm(), text="Lunch at noon tomorrow?", tools=Spy().tools())
    assert v.verdict == "likely_safe"


@pytest.mark.parametrize("codes,text,expected", [
    ({"ai_advance_fee"}, "You inherited money, pay a fee", "advance_fee"),
    ({"ai_emotional_money_request", "ai_secrecy"}, "I am stuck overseas", "emotional"),
    ({"ai_advance_fee", "ai_moves_to_private_channel"}, "Earn $500 per day, message me on Telegram", "fake_job"),
    ({"ai_requests_sensitive_info"}, "send your card number", "credential"),
])
def test_new_types(codes, text, expected):
    assert classify(codes, ExtractedClaims(transcript=text)).id == expected
