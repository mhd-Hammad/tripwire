import asyncio
import io

import pytest
import segno

from app.pipeline import qr as qr_mod
from app.pipeline.qr import read_qr_codes, split_payloads
from tests.test_analyze import Spy
from tests.test_api import FakeLLM
from app.pipeline.analyze import analyze


def qr_png(text: str, scale: int = 6) -> bytes:
    buf = io.BytesIO()
    segno.make(text, error="m").save(buf, kind="png", scale=scale, border=4)
    return buf.getvalue()


async def test_reads_a_url_from_a_qr_code():
    ev = await read_qr_codes(qr_png("https://paypa1-secure.top/pay?id=7"))
    assert ev.ok and ev.data["urls"] == ["https://paypa1-secure.top/pay?id=7"]
    assert [s.code for s in ev.signals] == ["qr_code_link"]


async def test_image_without_a_qr_code_is_fine():
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (120, 80), "white").save(buf, "PNG")
    ev = await read_qr_codes(buf.getvalue())
    assert ev.ok and ev.data["count"] == 0 and ev.signals == []


async def test_non_url_qr_content_is_counted_but_not_followed():
    ev = await read_qr_codes(qr_png("WIFI:T:WPA;S:cafe;P:secret;;"))
    assert ev.data["urls"] == [] and ev.data["other"] == 1 and ev.signals == []


@pytest.mark.parametrize("junk", [b"", b"not an image", b"\x89PNG\r\n\x1a\n" + b"\x00" * 50])
async def test_corrupt_images_do_not_crash(junk):
    ev = await read_qr_codes(junk)
    assert ev.ok is False and ev.error


async def test_huge_images_are_refused_from_the_header(monkeypatch):
    monkeypatch.setattr(qr_mod, "MAX_PIXELS", 100)
    ev = await read_qr_codes(qr_png("https://example.com"))
    assert ev.ok is False


async def test_slow_decoding_times_out(monkeypatch):
    import time

    monkeypatch.setattr(qr_mod, "_decode_sync", lambda data: time.sleep(1) or [])
    monkeypatch.setattr(qr_mod, "DECODE_TIMEOUT_S", 0.05)
    ev = await read_qr_codes(b"x")
    assert ev.ok is False and ev.error == "timeout"


def test_split_payloads():
    urls, other = split_payloads(["https://a.example/x", "HTTP://B.EXAMPLE", "pay-now.top/qr", "www.x.example", "tel:+15551234", "hello world", ""])
    assert urls == ["https://a.example/x", "HTTP://B.EXAMPLE", "pay-now.top/qr", "www.x.example"]
    assert other == ["tel:+15551234", "hello world"]


# ---- through the pipeline

async def test_qr_link_is_investigated_like_any_other_link():
    spy = Spy()
    llm = FakeLLM({"transcript": "Parking fine unpaid. Scan to pay within 24 hours."})
    v = await analyze(llm, image=qr_png("https://city-parking-pay.top/fine"), tools=spy.tools())
    assert "https://city-parking-pay.top/fine" in spy.calls["redirects"]
    assert v.claims.qr_urls == ["https://city-parking-pay.top/fine"]
    assert "qr_code_link" in {r.code for r in v.reasons}
    assert any(e.tool == "qr" for e in v.evidence)


async def test_a_screenshot_that_is_only_a_qr_code_still_gets_investigated():
    spy = Spy()
    v = await analyze(FakeLLM({"transcript": ""}), image=qr_png("https://scan-me.top/x"), tools=spy.tools())
    assert spy.calls["redirects"] == ["https://scan-me.top/x"]
    assert v.verdict in ("suspicious", "likely_safe", "scam")


async def test_a_qr_less_unreadable_screenshot_still_fails_as_before():
    from PIL import Image
    from app.pipeline.extractor import ExtractionError

    buf = io.BytesIO()
    Image.new("RGB", (60, 60), "white").save(buf, "PNG")
    with pytest.raises(ExtractionError):
        await analyze(FakeLLM({"transcript": ""}), image=buf.getvalue(), tools=Spy().tools())


async def test_same_link_in_text_and_qr_is_not_duplicated():
    spy = Spy()
    llm = FakeLLM({"transcript": "Pay at https://dup.example/pay or scan"})
    await analyze(llm, image=qr_png("https://dup.example/pay"), tools=spy.tools())
    assert spy.calls["redirects"] == ["https://dup.example/pay"]


async def test_text_input_never_runs_the_qr_reader():
    spy = Spy()
    v = await analyze(FakeLLM(), text="hello there friend", tools=spy.tools())
    assert not any(e.tool == "qr" for e in v.evidence)
