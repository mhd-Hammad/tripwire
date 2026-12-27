"""Application settings, read from environment variables (and a local .env)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

# Model chains, tried in order. Flash-Lite is first: in live checks it answered in 1-8s, while
# Gemma took 15-45s and often returned 503. Bulk jobs (benchmark) can pass models= to prefer Gemma.
TEXT_MODELS = ("gemini-3.5-flash-lite", "gemma-4-26b-a4b-it", "gemma-4-31b-it")
VISION_MODELS = ("gemini-3.5-flash-lite",)

# Groq models (OpenAI-compatible API). Free tier: about 100 requests a day and 8,000 tokens a minute per model,
# so they sit behind Gemini and are mostly a safety net. There is no Groq vision model here, images stay on Gemini.
GROQ_TEXT_MODELS = ("groq:qwen/qwen3.8-27b", "groq:openai/gpt-oss-20b", "groq:openai/gpt-oss-120b")

# Requests per minute, from the AI Studio rate-limit page for this key.
# We stay under the limit to avoid 429 responses.
DEFAULT_RPM = {
    "gemma-4-26b-a4b-it": 20,
    "gemma-4-31b-it": 20,
    "gemini-3.5-flash-lite": 12,
    "groq:qwen/qwen3.8-27b": 10,  # the 8,000 tokens a minute limit is what binds; a 429 puts the model on cooldown
    "groq:openai/gpt-oss-20b": 10,
    "groq:openai/gpt-oss-120b": 10,
}


@dataclass(frozen=True)
class Settings:
    gemini_api_key: str = field(default="", repr=False)  # repr=False keeps the key out of logs
    groq_api_key: str = field(default="", repr=False)
    groq_api_base: str = "https://api.groq.com/openai/v1"
    text_models: tuple[str, ...] = TEXT_MODELS
    vision_models: tuple[str, ...] = VISION_MODELS
    api_base: str = "https://generativelanguage.googleapis.com/v1beta"
    cache_path: Path = Path(".cache/llm.sqlite")
    # Caching is for development and benchmark reruns only. Off by default so users never
    # get stale verdicts or retained private content.
    cache_enabled: bool = False
    cache_ttl_s: int = 3600
    # Hard cap on one generate() call, across all retries and fallbacks.
    total_timeout_s: float = 45.0
    request_timeout_s: float = 60.0
    max_attempts_per_model: int = 3
    max_upload_bytes: int = 5 * 1024 * 1024
    max_text_chars: int = 10_000
    rate_per_minute: int = 8  # analyses per client per minute
    daily_cap: int = 120  # analyses per day for the whole service; each uses about 3 model requests, and the free quota is about 500 a day
    max_concurrent: int = 3
    max_live_sessions: int = 20
    analysis_timeout_s: float = 90.0
    trust_proxy: bool = False  # read the client address from X-Forwarded-For (only behind a proxy you control)

    @classmethod
    def from_env(cls) -> "Settings":
        groq_key = os.environ.get("GROQ_API_KEY", "")
        # with a Groq key, its models join the chain after Flash-Lite and before Gemma
        text = (TEXT_MODELS[:1] + GROQ_TEXT_MODELS + TEXT_MODELS[1:]) if groq_key else TEXT_MODELS
        return cls(
            gemini_api_key=os.environ.get("GEMINI_API_KEY", ""),
            groq_api_key=groq_key,
            text_models=text,
            cache_path=Path(os.environ.get("TRIPWIRE_CACHE_PATH", ".cache/llm.sqlite")),
            cache_enabled=os.environ.get("TRIPWIRE_CACHE", "0") == "1",
            cache_ttl_s=int(os.environ.get("TRIPWIRE_CACHE_TTL_S", "3600")),
            rate_per_minute=int(os.environ.get("TRIPWIRE_RATE_PER_MINUTE", "8")),
            daily_cap=int(os.environ.get("TRIPWIRE_DAILY_CAP", "120")),
            max_concurrent=int(os.environ.get("TRIPWIRE_MAX_CONCURRENT", "3")),
            trust_proxy=os.environ.get("TRIPWIRE_TRUST_PROXY", "0") == "1",
        )
