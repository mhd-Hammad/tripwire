"""Small on-disk cache so repeated prompts (tests, benchmark reruns) cost no quota."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from pathlib import Path


def make_key(model_chain: tuple[str, ...], prompt: str, images: list[bytes] | None, json_mode: bool) -> str:
    h = hashlib.sha256()
    h.update(json.dumps([list(model_chain), prompt, json_mode], ensure_ascii=False).encode())
    for img in images or []:
        h.update(hashlib.sha256(img).digest())
    return h.hexdigest()


class DiskCache:
    def __init__(self, path: Path | str) -> None:
        path = Path(path)
        if str(path) != ":memory:":
            path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("CREATE TABLE IF NOT EXISTS llm (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        self._db.commit()

    def get(self, key: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT v FROM llm WHERE k = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def set(self, key: str, value: dict) -> None:
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO llm (k, v) VALUES (?, ?)", (key, json.dumps(value)))
            self._db.commit()
