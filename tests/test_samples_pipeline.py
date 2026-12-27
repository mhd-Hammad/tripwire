"""The 10 sample messages through the full pipeline, with a blank model reading and clean network results.

This pins down what the deterministic layers (patterns, rules, scoring) decide on their own.
"""

import json
from pathlib import Path

import pytest

from tests.test_analyze import Spy, llm
from app.pipeline.analyze import analyze

SAMPLES = {s["id"]: s for s in json.loads((Path(__file__).parent / "samples" / "messages.json").read_text())}


@pytest.mark.parametrize("sample", ["ceo-fraud", "tech-support", "crypto"])
async def test_payment_and_scare_scams_are_called_scams(sample):
    v = await analyze(llm(), text=SAMPLES[sample]["text"], tools=Spy().tools())
    assert v.verdict == "scam", (v.score, [r.code for r in v.reasons])


@pytest.mark.parametrize("sample", ["short-link", "job-offer", "delivery", "bank-sms"])
async def test_other_scams_are_at_least_suspicious(sample):
    v = await analyze(llm(), text=SAMPLES[sample]["text"], tools=Spy().tools())
    assert v.verdict in ("suspicious", "scam"), (v.score, [r.code for r in v.reasons])


@pytest.mark.parametrize("sample", ["legit-mixed", "no-evidence"])
async def test_legitimate_samples_are_likely_safe(sample):
    v = await analyze(llm(), text=SAMPLES[sample]["text"], tools=Spy().tools())
    assert v.verdict == "likely_safe", (v.score, [r.code for r in v.reasons])
