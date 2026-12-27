import json

import httpx
import pytest

from app.config import GROQ_TEXT_MODELS, Settings
from app.llm import LLMClient, LLMError
from app.llm.cache import DiskCache


def groq_ok(text="hello"):
    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": text, "reasoning": "hidden"}}]})


def gemini_ok(text="gem"):
    return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": text}]}}]})


class Router:
    """Routes by URL: Gemini model paths and the Groq chat endpoint, recording what was asked."""

    def __init__(self, gemini=None, groq=None):
        self.gemini, self.groq = gemini or {}, groq or {}
        self.calls: list[str] = []
        self.bodies: list[dict] = []
        self.headers: list[httpx.Headers] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.headers.append(request.headers)
        if "groq" in request.url.host:
            body = json.loads(request.content)
            self.bodies.append(body)
            name = "groq:" + body["model"]
            self.calls.append(name)
            return self.groq[name].pop(0) if isinstance(self.groq[name], list) else self.groq[name]
        name = request.url.path.split("/models/")[1].split(":")[0]
        self.calls.append(name)
        return self.gemini[name].pop(0)


async def no_sleep(_):
    return None


def client(router, **settings):
    settings.setdefault("gemini_api_key", "gem-key")
    settings.setdefault("groq_api_key", "groq-key")
    return LLMClient(Settings(**settings), http=httpx.AsyncClient(transport=httpx.MockTransport(router)), cache=DiskCache(":memory:"), sleep=no_sleep)


def test_groq_models_join_the_chain_only_when_a_key_is_present(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "g")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    assert not any(m.startswith("groq:") for m in Settings.from_env().text_models)
    monkeypatch.setenv("GROQ_API_KEY", "k")
    chain = Settings.from_env().text_models
    assert chain[0] == "gemini-3.5-flash-lite" and chain[1:4] == GROQ_TEXT_MODELS and chain[-1].startswith("gemma")
    assert all(not m.startswith("groq:") for m in Settings.from_env().vision_models)  # no vision model there


def test_the_groq_key_never_appears_in_the_settings_text():
    assert "secret-groq" not in repr(Settings(groq_api_key="secret-groq"))


async def test_groq_call_sends_a_bearer_header_and_returns_the_content_not_the_reasoning():
    r = Router(groq={"groq:openai/gpt-oss-20b": groq_ok("the answer")})
    res = await client(r).generate("hi", models=("groq:openai/gpt-oss-20b",))
    assert res.text == "the answer" and res.model == "groq:openai/gpt-oss-20b"
    assert r.headers[0]["authorization"] == "Bearer groq-key"
    assert r.bodies[0]["reasoning_effort"] == "low" and r.bodies[0]["messages"][0]["content"] == "hi"


async def test_reasoning_effort_is_only_sent_to_models_that_have_it():
    r = Router(groq={"groq:qwen/qwen3.8-27b": groq_ok()})
    await client(r).generate("hi", models=("groq:qwen/qwen3.8-27b",))
    assert "reasoning_effort" not in r.bodies[0]


async def test_gemini_failure_falls_through_to_groq():
    r = Router(gemini={"gemini-3.5-flash-lite": [httpx.Response(400)]}, groq={"groq:qwen/qwen3.8-27b": groq_ok("from groq")})
    res = await client(r).generate("hi", models=("gemini-3.5-flash-lite", "groq:qwen/qwen3.8-27b"))
    assert res.text == "from groq" and res.fallback is True


@pytest.mark.parametrize("response", [httpx.Response(200, json={"choices": []}), httpx.Response(200, json={"choices": [{"message": {"content": "  "}}]}), httpx.Response(200, text="<html>"), httpx.Response(400), httpx.Response(401)])
async def test_bad_groq_answers_are_errors_not_empty_text(response):
    r = Router(groq={"groq:qwen/qwen3.8-27b": [response]})
    with pytest.raises(LLMError):
        await client(r).generate("hi", models=("groq:qwen/qwen3.8-27b",))


async def test_images_are_never_sent_to_a_text_only_provider():
    r = Router(groq={"groq:qwen/qwen3.8-27b": groq_ok()})
    with pytest.raises(LLMError):
        await client(r).generate("describe", images=[b"x"], models=("groq:qwen/qwen3.8-27b",))
    assert r.calls == []


async def test_repeated_429_puts_a_model_on_cooldown_and_later_calls_skip_it_instantly():
    now = [0.0]
    r = Router(
        gemini={"gemini-3.5-flash-lite": [httpx.Response(429), httpx.Response(429)]},
        groq={"groq:qwen/qwen3.8-27b": groq_ok("a")},
    )
    c = LLMClient(Settings(gemini_api_key="g", groq_api_key="k"), http=httpx.AsyncClient(transport=httpx.MockTransport(r)),
                  cache=None, sleep=no_sleep, clock=lambda: now[0])
    chain = ("gemini-3.5-flash-lite", "groq:qwen/qwen3.8-27b")
    first = await c.generate("one", models=chain)
    assert first.text == "a" and r.calls.count("gemini-3.5-flash-lite") == 2  # tried twice, then stepped aside
    r.groq["groq:qwen/qwen3.8-27b"] = groq_ok("b")
    second = await c.generate("two", models=chain)
    assert second.text == "b" and r.calls.count("gemini-3.5-flash-lite") == 2  # not called at all this time
    now[0] += 301
    r.gemini["gemini-3.5-flash-lite"] = [gemini_ok("back")]
    third = await c.generate("three", models=chain)
    assert third.text == "back"  # the model is tried again after the cooldown


async def test_a_503_is_still_retried_and_does_not_trigger_the_cooldown():
    r = Router(gemini={"gemini-3.5-flash-lite": [httpx.Response(503), gemini_ok("ok")]})
    assert (await client(r).generate("hi", models=("gemini-3.5-flash-lite",))).text == "ok"
