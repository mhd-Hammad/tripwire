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

# Requests per minute, from the AI Studio rate-limit page for this key.
# We stay under the limit to avoid 429 responses.
DEFAULT_RPM = {
    "gemma-4-26b-a4b-it": 20,
    "gemma-4-31b-it": 20,
    "gemini-3.5-flash-lite": 12,
}


@dataclass(frozen=True)
class Settings:
    gemini_api_key: str = field(default="", repr=False)  # repr=False keeps the key out of logs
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

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            gemini_api_key=os.environ.get("GEMINI_API_KEY", ""),
            cache_path=Path(os.environ.get("TRIPWIRE_CACHE_PATH", ".cache/llm.sqlite")),
            cache_enabled=os.environ.get("TRIPWIRE_CACHE", "0") == "1",
            cache_ttl_s=int(os.environ.get("TRIPWIRE_CACHE_TTL_S", "3600")),
        )
