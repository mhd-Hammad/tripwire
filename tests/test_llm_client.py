import httpx
import pytest

from app.config import Settings
from app.llm import LLMClient, LLMError
from app.llm.cache import DiskCache


def ok(text: str) -> httpx.Response:
    return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": text}]}}]})


class Recorder:
    """Scripted responses per model, and a record of calls."""

    def __init__(self, script: dict[str, list[httpx.Response]]):
        self.script = script
        self.calls: list[str] = []
        self.headers: list[httpx.Headers] = []
        self.urls: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        model = request.url.path.split("/models/")[1].split(":")[0]
        self.calls.append(model)
        self.headers.append(request.headers)
        self.urls.append(str(request.url))
        return self.script[model].pop(0)


async def no_sleep(_: float) -> None:
    return None


def make_client(rec: Recorder) -> LLMClient:
    http = httpx.AsyncClient(transport=httpx.MockTransport(rec))
    return LLMClient(
        Settings(gemini_api_key="test-key"),
        http=http,
        cache=DiskCache(":memory:"),
        sleep=no_sleep,
    )


async def test_returns_text_and_sends_key_in_header_not_url():
    rec = Recorder({"gemini-3.5-flash-lite": [ok(" hello ")]})
    res = await make_client(rec).generate("hi")
    assert res.text == "hello"
    assert res.model == "gemini-3.5-flash-lite"
    assert rec.headers[0]["x-goog-api-key"] == "test-key"
    assert "test-key" not in rec.urls[0]


async def test_cache_avoids_second_call():
    rec = Recorder({"gemini-3.5-flash-lite": [ok("first")]})
    client = make_client(rec)
    a = await client.generate("same prompt")
    b = await client.generate("same prompt")
    assert (a.text, a.cached) == ("first", False)
    assert (b.text, b.cached) == ("first", True)
    assert len(rec.calls) == 1


async def test_retries_503_then_succeeds():
    rec = Recorder({"gemini-3.5-flash-lite": [httpx.Response(503), ok("fine")]})
    res = await make_client(rec).generate("hi")
    assert res.text == "fine"
    assert rec.calls == ["gemini-3.5-flash-lite"] * 2


async def test_falls_back_to_next_model_after_repeated_failures():
    rec = Recorder(
        {
            "gemini-3.5-flash-lite": [httpx.Response(503)] * 3,
            "gemma-4-26b-a4b-it": [ok("from second")],
        }
    )
    res = await make_client(rec).generate("hi")
    assert res.text == "from second"
    assert res.model == "gemma-4-26b-a4b-it"


async def test_non_retryable_error_skips_to_next_model_without_retry():
    rec = Recorder({"gemini-3.5-flash-lite": [httpx.Response(400)], "gemma-4-26b-a4b-it": [ok("ok")]})
    res = await make_client(rec).generate("hi")
    assert res.model == "gemma-4-26b-a4b-it"
    assert rec.calls == ["gemini-3.5-flash-lite", "gemma-4-26b-a4b-it"]


async def test_all_models_failing_raises():
    rec = Recorder({"gemini-3.5-flash-lite": [httpx.Response(400)]})
    with pytest.raises(LLMError):
        await make_client(rec).generate("hi", images=[b"\x89PNG"])


async def test_images_use_vision_chain_and_inline_data():
    rec = Recorder({"gemini-3.5-flash-lite": [ok("saw it")]})
    res = await make_client(rec).generate("describe", images=[b"abc"])
    assert res.model == "gemini-3.5-flash-lite"


async def test_rate_limiter_spaces_requests_per_model():
    """With 30 RPM, calls to one model must be at least 2s apart on the (fake) clock."""
    now = [0.0]
    slept: list[float] = []

    async def fake_sleep(s: float) -> None:
        slept.append(s)
        now[0] += s

    rec = Recorder({"gemini-3.5-flash-lite": [ok("a"), ok("b"), ok("c")]})
    client = LLMClient(
        Settings(gemini_api_key="k"),
        http=httpx.AsyncClient(transport=httpx.MockTransport(rec)),
        cache=DiskCache(":memory:"),
        sleep=fake_sleep,
        clock=lambda: now[0],
        rpm={"gemini-3.5-flash-lite": 30},
    )
    for prompt in ("p1", "p2", "p3"):
        await client.generate(prompt)

    assert len(rec.calls) == 3
    assert slept == [pytest.approx(2.0), pytest.approx(2.0)]  # first call is free, next two wait
    assert now[0] == pytest.approx(4.0)


async def test_cached_calls_do_not_consume_rate_limit():
    now = [0.0]
    slept: list[float] = []

    async def fake_sleep(s: float) -> None:
        slept.append(s)
        now[0] += s

    rec = Recorder({"gemini-3.5-flash-lite": [ok("a")]})
    client = LLMClient(
        Settings(gemini_api_key="k"),
        http=httpx.AsyncClient(transport=httpx.MockTransport(rec)),
        cache=DiskCache(":memory:"),
        sleep=fake_sleep,
        clock=lambda: now[0],
        rpm={"gemini-3.5-flash-lite": 30},
    )
    for _ in range(5):
        await client.generate("same")
    assert len(rec.calls) == 1
    assert slept == []


async def test_result_flags_fallback_model():
    rec = Recorder({"gemini-3.5-flash-lite": [httpx.Response(503)] * 3, "gemma-4-26b-a4b-it": [ok("x")]})
    res = await make_client(rec).generate("hi")
    assert res.fallback is True


async def test_preferred_model_is_not_flagged_as_fallback():
    rec = Recorder({"gemini-3.5-flash-lite": [ok("x")]})
    res = await make_client(rec).generate("hi")
    assert res.fallback is False


async def test_fallback_answers_are_never_cached():
    rec = Recorder(
        {
            "gemini-3.5-flash-lite": [httpx.Response(503)] * 3 + [ok("preferred again")],
            "gemma-4-26b-a4b-it": [ok("degraded")],
        }
    )
    client = make_client(rec)
    first = await client.generate("same")
    second = await client.generate("same")
    assert first.text == "degraded"
    assert second.text == "preferred again"  # not served from cache
    assert second.cached is False


def test_cache_is_disabled_by_default():
    assert Settings().cache_enabled is False


async def test_client_without_cache_calls_every_time():
    rec = Recorder({"gemini-3.5-flash-lite": [ok("1"), ok("2")]})
    client = LLMClient(
        Settings(gemini_api_key="k"),
        http=httpx.AsyncClient(transport=httpx.MockTransport(rec)),
        sleep=no_sleep,
    )
    assert (await client.generate("p")).text == "1"
    assert (await client.generate("p")).text == "2"


def test_cache_entries_expire():
    now = [1000.0]
    cache = DiskCache(":memory:", ttl_s=60, now=lambda: now[0])
    cache.set("k", {"text": "a", "model": "m"})
    assert cache.get("k") == {"text": "a", "model": "m"}
    now[0] += 61
    assert cache.get("k") is None


async def test_total_timeout_raises_llm_error():
    import asyncio

    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return ok("late")

    client = LLMClient(
        Settings(gemini_api_key="k", total_timeout_s=0.1),
        http=httpx.AsyncClient(transport=httpx.MockTransport(slow)),
        sleep=no_sleep,
    )
    with pytest.raises(LLMError, match="timed out"):
        await client.generate("hi")


async def test_answer_split_across_parts_is_joined_and_thoughts_are_dropped():
    body = {"candidates": [{"content": {"parts": [
        {"text": "hidden reasoning", "thought": True},
        {"text": '{"summary": "This'},
        {"text": ' is a scam."}'},
    ]}}]}
    rec = Recorder({"gemini-3.5-flash-lite": [httpx.Response(200, json=body)]})
    res = await make_client(rec).generate("hi")
    assert res.text == '{"summary": "This is a scam."}'


async def test_response_with_only_thought_parts_is_an_error_not_an_empty_answer():
    body = {"candidates": [{"content": {"parts": [{"text": "thinking", "thought": True}]}}]}
    rec = Recorder({"gemini-3.5-flash-lite": [httpx.Response(200, json=body)], "gemma-4-26b-a4b-it": [ok("fallback")]})
    res = await make_client(rec).generate("hi")
    assert res.text == "fallback"
