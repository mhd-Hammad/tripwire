import asyncio
import json

from fastapi.testclient import TestClient

from app.config import Settings
from app.llm import LLMError
from app.main import create_app
from app.models import Verdict
from app.pipeline.analyze import analyze
from app.pipeline.evidence import Evidence, Signal
from tests.test_analyze import Spy, llm
from tests.test_api import PNG, FakeLLM


def events_of(lines):
    return [json.loads(line) for line in lines if line.strip()]


def stream(client, **kw):
    with client.stream("POST", "/api/analyze/stream", **kw) as r:
        return r.status_code, r.headers, events_of(r.iter_lines())


def make(llm_client=None, **settings):
    return TestClient(create_app(settings=Settings(**settings), llm=llm_client or FakeLLM(), tools=Spy().tools()))


# ---- the pipeline's own events

async def collect(text, spy=None, **llm_kw):
    got: list[dict] = []

    async def sink(e):
        got.append(e)

    verdict = await analyze(llm(**llm_kw), text=text, tools=(spy or Spy()).tools(), on_event=sink)
    return verdict, got


async def test_events_arrive_in_a_sensible_order():
    v, ev = await collect("Verify at https://chase-secure-login.top/x now", claimed_sender="Chase")
    kinds = [(e["type"], e.get("stage") or e.get("tool"), e.get("status")) for e in ev]
    assert kinds[0] == ("stage", "reading", None)
    assert kinds[1][0] == "claims"
    assert ("check", "redirects", "running") in kinds and ("check", "redirects", "done") in kinds
    assert kinds.index(("check", "redirects", "running")) < kinds.index(("check", "redirects", "done"))
    stages = [k[1] for k in kinds if k[0] == "stage"]
    assert stages == ["reading", "scoring", "analyst", "explaining"]
    assert ("check", "message_rules", "done") in kinds and ("check", "lookalike", "done") in kinds
    assert isinstance(v, Verdict)


async def test_claims_event_summarises_what_was_found():
    _, ev = await collect("Call +1 415 555 0132 or visit https://a.example.com and https://b.example.com")
    claims = next(e for e in ev if e["type"] == "claims")
    assert claims["links"] == 2 and claims["phones"] == 1


async def test_done_events_carry_the_full_evidence():
    _, ev = await collect("Visit https://example-shop.com/deal")
    done = [e for e in ev if e["type"] == "check" and e["status"] == "done"]
    assert done and all("evidence" in e and e["evidence"]["tool"] == e["tool"] for e in done)


async def test_a_failing_tool_still_reports_done_with_the_error():
    async def boom(h):
        raise RuntimeError("x")

    _, ev = await collect("Visit https://example-shop.com/deal", Spy(age=boom))
    age = next(e for e in ev if e["type"] == "check" and e["tool"] == "domain_age" and e["status"] == "done")
    assert age["evidence"]["ok"] is False and age["evidence"]["error"] == "RuntimeError"


async def test_no_sink_means_no_change_in_behaviour():
    a = await analyze(llm(), text="Buy gift cards and send me the codes.", tools=Spy().tools())
    _, ev = await collect("Buy gift cards and send me the codes.")
    assert a.verdict == "scam" and ev


# ---- the HTTP stream

def test_stream_sends_progress_then_the_result():
    with make() as c:
        status, headers, ev = stream(c, data={"text": "Buy gift cards and send me the codes."})
    assert status == 200 and headers["content-type"].startswith("application/x-ndjson")
    assert ev[0] == {"type": "stage", "stage": "reading"}
    assert ev[-1]["type"] == "result"
    result = ev[-1]["verdict"]
    assert result["verdict"] == "scam" and result["explanation"]["steps"]
    assert [e["type"] for e in ev].count("result") == 1


def test_stream_result_matches_the_plain_endpoint():
    with make() as c:
        plain = c.post("/api/analyze", data={"text": "Buy gift cards and send me the codes."}).json()
    with make() as c:
        _, _, ev = stream(c, data={"text": "Buy gift cards and send me the codes."})
    assert ev[-1]["verdict"]["verdict"] == plain["verdict"] and ev[-1]["verdict"]["score"] == plain["score"]


def test_input_errors_are_normal_http_errors_before_streaming():
    with make(max_text_chars=10) as c:
        s1, _, _ = stream(c, data={"text": "x" * 11})
        s2, _, _ = stream(c, data={})
        s3, _, _ = stream(c, files={"image": ("a.png", b"<html>", "image/png")})
    assert (s1, s2, s3) == (413, 422, 415)


def test_stream_obeys_the_rate_limit_and_daily_cap():
    with make(rate_per_minute=1) as c:
        assert stream(c, data={"text": "hi there"})[0] == 200
        assert stream(c, data={"text": "hi there"})[0] == 429
    with make(daily_cap=1) as c:
        assert stream(c, data={"text": "hi there"})[0] == 200
        assert stream(c, data={"text": "hi there"})[0] == 503


def test_failure_mid_stream_is_an_error_event_and_gives_the_slot_back():
    bad = FakeLLM({"transcript": ""})  # screenshot with no readable text
    with make(bad, daily_cap=1) as c:
        status, _, ev = stream(c, files={"image": ("a.png", PNG, "image/png")})
        assert status == 200 and ev[-1]["type"] == "error" and ev[-1]["status"] == 422
        ok_status, _, ok_ev = stream(c, data={"text": "Buy gift cards and send me the codes."})
    assert ok_status == 200 and ok_ev[-1]["type"] == "result"


def test_slow_analysis_streams_a_timeout_error():
    with make(FakeLLM(delay=2), analysis_timeout_s=0.1) as c:
        _, _, ev = stream(c, data={"text": "hello there friend"})
    assert ev[-1]["type"] == "error" and ev[-1]["status"] == 503 and "busy" in ev[-1]["message"]


def test_unexpected_error_in_stream_leaks_nothing(monkeypatch):
    import app.main as main_mod

    async def boom(*a, **k):
        raise RuntimeError("SECRET_DETAIL")

    monkeypatch.setattr(main_mod, "analyze", boom)
    with make() as c:
        _, _, ev = stream(c, data={"text": "SECRET_MESSAGE"})
    assert ev[-1]["status"] == 500 and "SECRET" not in json.dumps(ev)


def test_stream_has_no_store_and_security_headers():
    with make() as c:
        _, headers, _ = stream(c, data={"text": "hello there friend"})
    assert headers["cache-control"] == "no-store" and headers["x-content-type-options"] == "nosniff"
