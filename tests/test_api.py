import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.llm import LLMError, LLMResult
from app.main import create_app
from tests.test_analyze import Spy

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
BASE = {"transcript": "", "language": "English", "claimed_sender": None, "brands": [], "payment_requests": [], "claims": []}


class FakeLLM:
    def __init__(self, data=None, *, delay=0.0, error: Exception | None = None):
        self.data, self.delay, self.error, self.calls = {**BASE, **(data or {})}, delay, error, 0

    async def generate(self, prompt, **kw):
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error:
            raise self.error
        return LLMResult(text=json.dumps(self.data), model="fake")

    async def aclose(self):
        pass


def make(llm=None, **settings):
    app = create_app(settings=Settings(**settings), llm=llm or FakeLLM(), tools=Spy().tools())
    return TestClient(app)


def post_text(c, text="Buy gift cards and send me the codes.", **kw):
    return c.post("/api/analyze", data={"text": text}, **kw)


def test_text_analysis_returns_a_full_verdict():
    with make() as c:
        r = post_text(c)
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "scam" and body["score"] >= 70
    assert body["explanation"]["headline"] and body["explanation"]["steps"] and body["explanation"]["report_draft"]
    assert {"reasons", "caveats", "claims", "evidence", "confidence"} <= body.keys()


def test_screenshot_analysis():
    llm = FakeLLM({"transcript": "Buy gift cards and send me the codes."})
    with make(llm) as c:
        r = c.post("/api/analyze", files={"image": ("shot.png", PNG, "image/png")})
    assert r.status_code == 200 and r.json()["verdict"] == "scam"


def test_nothing_sent_is_rejected():
    with make() as c:
        r = c.post("/api/analyze", data={})
    assert r.status_code == 422 and "Paste the message" in r.json()["error"]


def test_text_and_image_together_are_rejected():
    with make() as c:
        r = c.post("/api/analyze", data={"text": "hi"}, files={"image": ("a.png", PNG, "image/png")})
    assert r.status_code == 422


def test_overlong_text_is_rejected_before_any_model_call():
    llm = FakeLLM()
    with make(llm, max_text_chars=50) as c:
        r = post_text(c, "x" * 51)
    assert r.status_code == 413 and llm.calls == 0


def test_oversized_image_is_rejected():
    with make(max_upload_bytes=100) as c:
        r = c.post("/api/analyze", files={"image": ("a.png", PNG + b"0" * 200, "image/png")})
    assert r.status_code == 413


def test_non_image_with_image_name_is_rejected_by_its_bytes():
    with make() as c:
        r = c.post("/api/analyze", files={"image": ("evil.png", b"<html><script>alert(1)</script>", "image/png")})
    assert r.status_code == 415


def test_rate_limit_per_client_with_retry_after():
    with make(rate_per_minute=2) as c:
        codes = [post_text(c).status_code for _ in range(3)]
        blocked = post_text(c)
    assert codes == [200, 200, 429]
    assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) >= 1


def test_daily_cap_returns_friendly_503():
    with make(daily_cap=1) as c:
        assert post_text(c).status_code == 200
        r = post_text(c)
    assert r.status_code == 503 and "daily limit" in r.json()["error"]


def test_failed_analysis_does_not_use_up_the_daily_budget():
    llm = FakeLLM({"transcript": ""})  # image with no readable text -> extraction error
    with make(llm, daily_cap=1) as c:
        bad = c.post("/api/analyze", files={"image": ("a.png", PNG, "image/png")})
        good = post_text(c)
    assert bad.status_code == 422 and good.status_code == 200


def test_slow_analysis_times_out_with_503():
    with make(FakeLLM(delay=2), analysis_timeout_s=0.1) as c:
        r = post_text(c)
    assert r.status_code == 503 and "busy" in r.json()["error"]


def test_model_outage_on_text_still_returns_a_pattern_based_verdict():
    with make(FakeLLM(error=LLMError("down"))) as c:
        r = post_text(c)
    body = r.json()
    assert r.status_code == 200 and body["verdict"] == "scam"
    assert body["claims"]["degraded"] is True
    assert any("AI reading step" in cv for cv in body["caveats"])


def test_unexpected_error_does_not_leak_details_or_message_text(monkeypatch):
    import app.main as main_mod

    async def boom(*a, **k):
        raise RuntimeError("secret internal detail with SECRET_MESSAGE_TEXT")

    monkeypatch.setattr(main_mod, "analyze", boom)
    with make() as c:
        r = post_text(c, "SECRET_MESSAGE_TEXT")
    assert r.status_code == 500
    assert "SECRET" not in r.text and "internal detail" not in r.text


def test_security_headers_present():
    with make() as c:
        r = c.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"


def test_unknown_route_has_json_error_and_docs_are_off():
    with make() as c:
        assert c.get("/nope").status_code == 404
        assert c.get("/docs").status_code == 404
        assert c.get("/openapi.json").status_code == 404


def test_forwarded_header_is_ignored_unless_proxy_is_trusted():
    with make(rate_per_minute=1) as c:
        h = lambda ip: {"X-Forwarded-For": ip}
        assert post_text(c, headers=h("1.1.1.1")).status_code == 200
        assert post_text(c, headers=h("2.2.2.2")).status_code == 429  # spoofed address did not buy a fresh quota


def test_trusted_proxy_uses_the_visitor_address_from_the_forwarded_header():
    with make(rate_per_minute=1, trust_proxy=True) as c:
        assert post_text(c, headers={"X-Forwarded-For": "9.9.9.9, 10.0.0.1"}).status_code == 200
        assert post_text(c, headers={"X-Forwarded-For": "8.8.8.8, 10.0.0.1"}).status_code == 200  # a different visitor behind the same proxy
        assert post_text(c, headers={"X-Forwarded-For": "9.9.9.9, 10.0.0.2"}).status_code == 429  # the same visitor again


def test_cloudflare_header_wins_because_visitors_cannot_forge_it():
    with make(rate_per_minute=1, trust_proxy=True) as c:
        assert post_text(c, headers={"CF-Connecting-IP": "5.5.5.5", "X-Forwarded-For": "1.1.1.1"}).status_code == 200
        assert post_text(c, headers={"CF-Connecting-IP": "5.5.5.5", "X-Forwarded-For": "2.2.2.2"}).status_code == 429


def test_client_address_helper():
    from app.main import client_address

    assert client_address({"x-forwarded-for": "7.7.7.7, 10.0.0.1"}, "10.0.0.9", True) == "7.7.7.7"
    assert client_address({"x-forwarded-for": "7.7.7.7"}, "10.0.0.9", False) == "10.0.0.9"  # not trusted: the real peer
    assert client_address({}, None, True) == "unknown"


def test_home_page_and_assets_are_served():
    with make() as c:
        home = c.get("/")
        js = c.get("/static/app.js")
        css = c.get("/static/styles.css")
    assert home.status_code == 200 and "Got a message that feels off?" in home.text
    assert js.status_code == 200 and css.status_code == 200


def test_page_has_no_inline_script_and_a_strict_content_security_policy():
    with make() as c:
        home = c.get("/")
    csp = home.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "'unsafe-inline'" not in csp and "frame-ancestors 'none'" in csp
    assert "default-src 'none'" in csp
    import re

    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", home.text)  # every script tag loads a file
    assert " onclick=" not in home.text and "style=" not in home.text


def test_page_has_the_privacy_notice():
    with make() as c:
        assert "sent to Google" in c.get("/").text


def test_script_never_writes_untrusted_text_as_html():
    from pathlib import Path

    for name in ("app.js", "live.js"):
        js = (Path(__file__).parent.parent / "app" / "static" / name).read_text()
        for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            assert banned not in js, (name, banned)


def test_no_logo_or_favicon_assets():
    from pathlib import Path

    static = Path(__file__).parent.parent / "app" / "static"
    assert sorted(p.name for p in static.iterdir()) == ["app.js", "index.html", "live.html", "live.js", "styles.css"]
    with make() as c:
        assert c.get("/favicon.ico").status_code == 204
        assert 'rel="icon"' not in c.get("/").text


def test_report_can_be_copied_downloaded_and_printed_from_the_page():
    with make() as c:
        html = c.get("/").text
    for button_id in ("copy", "download", "print"):
        assert f'id="{button_id}"' in html


def test_live_page_has_no_inline_script_and_links_back():
    import re

    with make() as c:
        html = c.get("/live").text
        home = c.get("/").text
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html) and " onclick=" not in html and "style=" not in html
    assert 'href="/live"' in home and 'href="/"' in html
    assert "no audio" in html.lower() or "No audio" in html
