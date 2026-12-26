"""Application settings, read from environment variables (and a local .env)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

# Model chains, tried in order. The first entry is the preferred model.
TEXT_MODELS = ("gemma-4-26b-a4b-it", "gemma-4-31b-it", "gemini-3.5-flash-lite")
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
    request_timeout_s: float = 60.0
    max_attempts_per_model: int = 3
    max_upload_bytes: int = 5 * 1024 * 1024

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            gemini_api_key=os.environ.get("GEMINI_API_KEY", ""),
            cache_path=Path(os.environ.get("TRIPWIRE_CACHE_PATH", ".cache/llm.sqlite")),
        )
