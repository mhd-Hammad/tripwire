"""Deterministic extraction of links, phone numbers and emails.

These run on every input so the language model can neither drop a link nor invent one.
"""

from __future__ import annotations

import re

_SCHEME_URL = re.compile(r"""\bhttps?://[^\s<>"'`\])}]+""", re.IGNORECASE)
_WWW_URL = re.compile(r"""\bwww\.[^\s<>"'`\])}]+""", re.IGNORECASE)
# Bare domains are only matched for TLDs that scam messages commonly use, to avoid "e.g." noise.
_TLDS = (
    "com|net|org|info|biz|xyz|top|club|online|site|shop|store|live|link|click|support|help|"
    "app|dev|io|co|me|ly|gl|cc|tk|ml|ga|cf|gq|ru|cn|us|uk|in|pk"
)
_BARE_URL = re.compile(
    rf"""(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:{_TLDS})\b(?:/[^\s<>"'`\])}}]*)?""",
    re.IGNORECASE,
)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
_PHONE = re.compile(r"(?<![\w/])\+?\d[\d\s().-]{6,}\d(?![\w/])")

_TRAILING = ".,;:!?'\""


def _clean_url(u: str) -> str:
    return u.rstrip(_TRAILING)


def find_urls(text: str) -> list[str]:
    found: list[str] = []
    spans: list[tuple[int, int]] = [m.span() for m in _EMAIL.finditer(text)]

    def inside_known(start: int) -> bool:
        return any(a <= start < b for a, b in spans)

    # most specific first, so a later pattern never re-reports part of an earlier match
    for rx in (_SCHEME_URL, _WWW_URL, _BARE_URL):
        for m in rx.finditer(text):
            if inside_known(m.start()):
                continue
            found.append(_clean_url(m.group()))
            spans.append(m.span())
    return _dedupe(found)


def find_emails(text: str) -> list[str]:
    return _dedupe(m.group() for m in _EMAIL.finditer(text))


def find_phone_numbers(text: str) -> list[str]:
    out = []
    for m in _PHONE.finditer(text):
        raw = m.group().strip()
        digits = re.sub(r"\D", "", raw)
        if 8 <= len(digits) <= 15:
            out.append(raw)
    return _dedupe(out)


def _dedupe(items) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        key = item.lower()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out
