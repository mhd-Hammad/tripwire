import json
from pathlib import Path

import pytest

from app.pipeline import patterns

SAMPLES = json.loads((Path(__file__).parent / "samples" / "messages.json").read_text())


@pytest.mark.parametrize("s", SAMPLES, ids=[s["id"] for s in SAMPLES])
def test_sample(s):
    # exact match: nothing missed, nothing extra (emails and "e.g." must not become urls)
    assert patterns.find_urls(s["text"]) == s["urls"]
    assert patterns.find_emails(s["text"]) == s["emails"]
    assert patterns.find_phone_numbers(s["text"]) == s["phones"]



def test_dedupes_case_insensitively():
    assert patterns.find_urls("http://A.com/x and http://a.com/x") == ["http://A.com/x"]


def test_order_numbers_are_not_phones():
    assert patterns.find_phone_numbers("Order #12345 total 2024") == []
