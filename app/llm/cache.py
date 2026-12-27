"""Small on-disk cache for development and benchmark reruns.

Entries expire after a TTL. The product keeps this disabled by default (see Settings).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Callable


def make_key(model_chain: tuple[str, ...], prompt: str, images: list[bytes] | None, json_mode: bool) -> str:
    h = hashlib.sha256()
    h.update(json.dumps([list(model_chain), prompt, json_mode], ensure_ascii=False).encode())
    for img in images or []:
        h.update(hashlib.sha256(img).digest())
    return h.hexdigest()


class DiskCache:
    def __init__(self, path: Path | str, ttl_s: int = 3600, now: Callable[[], float] = time.time) -> None:
        path = Path(path)
        if str(path) != ":memory:":
            path.parent.mkdir(parents=True, exist_ok=True)
        self._ttl = ttl_s
        self._now = now
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("CREATE TABLE IF NOT EXISTS llm_v2 (k TEXT PRIMARY KEY, v TEXT NOT NULL, ts REAL NOT NULL)")
        self._db.commit()

    def get(self, key: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT v, ts FROM llm_v2 WHERE k = ?", (key,)).fetchone()
            if row is None:
                return None
            if self._now() - row[1] > self._ttl:
                self._db.execute("DELETE FROM llm_v2 WHERE k = ?", (key,))
                self._db.commit()
                return None
        return json.loads(row[0])

    def set(self, key: str, value: dict) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO llm_v2 (k, v, ts) VALUES (?, ?, ?)", (key, json.dumps(value), self._now())
            )
            self._db.commit()
