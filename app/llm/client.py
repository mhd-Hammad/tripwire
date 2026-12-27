"""Async Gemini client with disk cache, per-model rate limiting, retry and model fallback."""

from __future__ import annotations

import asyncio
import base64
import logging
import random
import time
from dataclasses import dataclass
from typing import Awaitable, Callable

import httpx

from app.config import DEFAULT_RPM, Settings
from app.llm.cache import DiskCache, make_key

log = logging.getLogger("tripwire.llm")

RETRYABLE_STATUS = {429, 500, 502, 503, 504}
COOLDOWN_S = 300.0


class LLMError(RuntimeError):
    """Raised when every model in the chain failed."""


@dataclass(frozen=True)
class LLMResult:
    text: str
    model: str
    cached: bool = False
    fallback: bool = False  # True when a model other than the preferred one answered


class _RateLimiter:
    """Spaces requests for one model so we stay under its requests-per-minute limit."""

    def __init__(self, rpm: int, clock: Callable[[], float], sleep: Callable[[float], Awaitable[None]]) -> None:
        self._interval = 60.0 / max(rpm, 1)
        self._next_at = 0.0
        self._lock = asyncio.Lock()
        self._clock = clock
        self._sleep = sleep

    async def wait(self) -> None:
        async with self._lock:
            now = self._clock()
            if now < self._next_at:
                await self._sleep(self._next_at - now)
                now = self._clock()
            self._next_at = max(now, self._next_at) + self._interval


class LLMClient:
    def __init__(
        self,
        settings: Settings,
        *,
        http: httpx.AsyncClient | None = None,
        cache: DiskCache | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        rpm: dict[str, int] | None = None,
    ) -> None:
        self._settings = settings
        self._http = http or httpx.AsyncClient(timeout=settings.request_timeout_s)
        if cache is not None:
            self._cache: DiskCache | None = cache
        elif settings.cache_enabled:
            self._cache = DiskCache(settings.cache_path, settings.cache_ttl_s)
        else:
            self._cache = None
        self._sleep = sleep
        self._clock = clock
        self._rpm = {**DEFAULT_RPM, **(rpm or {})}
        self._limiters: dict[str, _RateLimiter] = {}
        self._cooldown: dict[str, float] = {}  # model -> time before which it is skipped after repeated 429s

    async def aclose(self) -> None:
        await self._http.aclose()

    def _limiter(self, model: str) -> _RateLimiter:
        if model not in self._limiters:
            self._limiters[model] = _RateLimiter(self._rpm.get(model, 10), self._clock, self._sleep)
        return self._limiters[model]

    async def generate(
        self,
        prompt: str,
        *,
        images: list[bytes] | None = None,
        image_mime: str = "image/png",
        json_mode: bool = False,
        models: tuple[str, ...] | None = None,
    ) -> LLMResult:
        """Return the model's text, within the total time limit. Images use the vision chain."""
        try:
            async with asyncio.timeout(self._settings.total_timeout_s):
                return await self._generate(prompt, images, image_mime, json_mode, models)
        except TimeoutError as exc:
            raise LLMError(f"timed out after {self._settings.total_timeout_s:.0f}s") from exc

    async def _generate(
        self,
        prompt: str,
        images: list[bytes] | None,
        image_mime: str,
        json_mode: bool,
        models: tuple[str, ...] | None,
    ) -> LLMResult:
        chain = models or (self._settings.vision_models if images else self._settings.text_models)
        key = make_key(chain, prompt, images, json_mode)

        if self._cache is not None:
            hit = self._cache.get(key)
            if hit is not None:
                return LLMResult(text=hit["text"], model=hit["model"], cached=True, fallback=hit["model"] != chain[0])

        last_error: Exception | None = None
        for model in chain:
            try:
                text = await self._call_with_retry(model, prompt, images, image_mime, json_mode)
            except LLMError as exc:
                log.warning("model %s failed, trying next: %s", model, exc)
                last_error = exc
                continue
            is_fallback = model != chain[0]
            # Never store a fallback answer: it would outlive the outage that caused it.
            if self._cache is not None and not is_fallback:
                self._cache.set(key, {"text": text, "model": model})
            return LLMResult(text=text, model=model, fallback=is_fallback)

        raise LLMError(f"all models failed: {last_error}")

    async def _call_with_retry(
        self, model: str, prompt: str, images: list[bytes] | None, image_mime: str, json_mode: bool
    ) -> str:
        attempts = self._settings.max_attempts_per_model
        if self._clock() < self._cooldown.get(model, 0.0):
            raise LLMError(f"{model}: cooling down after repeated rate limits")  # skip at once, do not wait and retry
        for attempt in range(1, attempts + 1):
            await self._limiter(model).wait()
            try:
                return await self._call_once(model, prompt, images, image_mime, json_mode)
            except _Retryable as exc:
                if str(exc) == "HTTP 429" and attempt >= 2:
                    # a daily or per-minute quota that retrying will not fix: step aside for a while
                    self._cooldown[model] = self._clock() + COOLDOWN_S
                    raise LLMError(f"{model}: rate limited, cooling down") from exc
                if attempt == attempts:
                    raise LLMError(f"{model}: {exc}") from exc
                delay = min(2 ** attempt, 20) + random.uniform(0, 0.5)
                log.info("%s attempt %d failed (%s); retrying in %.1fs", model, attempt, exc, delay)
                await self._sleep(delay)
        raise LLMError(f"{model}: exhausted attempts")  # pragma: no cover

    async def _call_once(
        self, model: str, prompt: str, images: list[bytes] | None, image_mime: str, json_mode: bool
    ) -> str:
        if model.startswith("groq:"):
            return await self._call_groq(model[5:], prompt, images, image_mime, json_mode)
        parts: list[dict] = [{"text": prompt}]
        for img in images or []:
            parts.append({"inline_data": {"mime_type": image_mime, "data": base64.b64encode(img).decode()}})
        body: dict = {"contents": [{"parts": parts}]}
        if json_mode:
            body["generationConfig"] = {"responseMimeType": "application/json"}

        url = f"{self._settings.api_base}/models/{model}:generateContent"
        try:
            resp = await self._http.post(
                url,
                json=body,
                headers={"x-goog-api-key": self._settings.gemini_api_key},  # header, never in the URL or logs
            )
        except httpx.TransportError as exc:
            raise _Retryable(f"network error: {type(exc).__name__}") from exc

        if resp.status_code in RETRYABLE_STATUS:
            raise _Retryable(f"HTTP {resp.status_code}")
        if resp.status_code != 200:
            raise LLMError(f"{model}: HTTP {resp.status_code}")

        try:
            data = resp.json()
            parts_out = data["candidates"][0]["content"]["parts"]
            # An answer can arrive split across several parts; "thought" parts are not part of it.
            texts = [p["text"] for p in parts_out if "text" in p and not p.get("thought")]
            if not texts:
                raise KeyError("no text parts")
            return "".join(texts).strip()
        except (KeyError, IndexError, ValueError) as exc:
            raise LLMError(f"{model}: unexpected response shape") from exc


    async def _call_groq(self, model: str, prompt: str, images: list[bytes] | None, image_mime: str, json_mode: bool) -> str:
        if images:
            raise LLMError(f"groq:{model}: no image support here")
        body: dict = {"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2, "max_tokens": 1500}
        if model.startswith("openai/gpt-oss"):
            body["reasoning_effort"] = "low"  # keeps the hidden reasoning, and the token bill, small
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        try:
            resp = await self._http.post(
                f"{self._settings.groq_api_base}/chat/completions",
                json=body,
                headers={"Authorization": f"Bearer {self._settings.groq_api_key}"},  # header only, never logged
            )
        except httpx.TransportError as exc:
            raise _Retryable(f"network error: {type(exc).__name__}") from exc
        if resp.status_code in RETRYABLE_STATUS:
            raise _Retryable(f"HTTP {resp.status_code}")
        if resp.status_code != 200:
            raise LLMError(f"groq:{model}: HTTP {resp.status_code}")
        try:
            content = resp.json()["choices"][0]["message"]["content"]
            if not isinstance(content, str) or not content.strip():
                raise KeyError("empty content")
            return content.strip()
        except (KeyError, IndexError, ValueError) as exc:
            raise LLMError(f"groq:{model}: unexpected response shape") from exc


class _Retryable(Exception):
    pass
