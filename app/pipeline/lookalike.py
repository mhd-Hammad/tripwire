"""Evidence tool: does this link imitate a well-known brand, or contradict who the message claims to be?

Pure code, no network. Four ideas:
  1. brand names hidden in the subdomain or domain of an unrelated site
  2. look-alike spellings: paypa1, rnicrosoft, typos, and Cyrillic or Greek letters that look Latin
  3. the link's site is not one the claimed brand really uses
  4. throwaway-style domains (cheap TLDs, long hyphenated names)
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

from app.data.brands import ALIASES, BRANDS, COMMON_WORDS, KEYWORDS, RISKY_TLDS, TRUSTED_TLDS, display_name
from app.pipeline.evidence import Evidence, Signal
from app.pipeline.urlutil import hostname_of, is_ip_literal, registered_domain

_KW = rf"(?:{KEYWORDS})"

# Letters from other scripts that are visually near-identical to Latin letters.
_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n", "ԛ": "q", "ԝ": "w", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "μ": "u", "ɩ": "i", "ᴠ": "v", "ℓ": "l", "ǀ": "l",
}
_DIGIT_LOOKALIKES = {"0": "o", "3": "e", "5": "s", "$": "s", "@": "a", "4": "a"}


def _decode_host(host: str) -> str:
    """Turn punycode labels (xn--...) back into Unicode so look-alike letters are visible."""
    out = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def _scripts(text: str) -> set[str]:
    scripts = set()
    for ch in text:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            if name.startswith("LATIN"):
                scripts.add("LATIN")
            elif name.startswith("CYRILLIC"):
                scripts.add("CYRILLIC")
            elif name.startswith("GREEK"):
                scripts.add("GREEK")
            else:
                scripts.add(name.split(" ")[0] or "OTHER")
    return scripts


def _skeletons(token: str) -> set[str]:
    """Plausible ASCII readings of a token, so paypa1 and rnicrosoft can be matched to a brand."""
    t = unicodedata.normalize("NFKC", token.lower())
    t = "".join(_CONFUSABLES.get(c, c) for c in t)
    base = "".join(_DIGIT_LOOKALIKES.get(c, c) for c in t)
    variants = {t, base}
    for v in list(variants):
        variants.add(v.replace("rn", "m"))
        variants.add(v.replace("vv", "w"))
    for v in list(variants):
        if "1" in v:
            variants.add(v.replace("1", "l"))
            variants.add(v.replace("1", "i"))
    return {v for v in variants if v}


def _edit_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (adjacent swaps count as one edit)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def _split_domain(host: str) -> tuple[str, str, list[str]]:
    """Return (label of registrable domain, its suffix, subdomain labels)."""
    reg = registered_domain(host)
    reg_labels = reg.split(".")
    label, suffix = reg_labels[0], ".".join(reg_labels[1:])
    subs = host[: -len(reg)].rstrip(".").split(".") if host != reg and host.endswith(reg) else []
    return label, suffix, [s for s in subs if s]


def is_official(host: str, brand: str) -> bool:
    reg = registered_domain(host)
    if reg in BRANDS[brand]:
        return True
    label, _, suffix = reg.partition(".")
    return label == brand and suffix in TRUSTED_TLDS


def resolve_brand(name: str) -> str | None:
    """Map a brand name from a message ('Google Play', 'PayPal Inc.') to a known brand token."""
    n = re.sub(r"[^a-z0-9-]", "", name.lower())
    if n in BRANDS:
        return n
    if n in ALIASES:
        return ALIASES[n]
    for token in sorted(BRANDS, key=len, reverse=True):
        if len(token) >= 5 and token in n:
            return token
    for alias, token in ALIASES.items():
        if len(alias) >= 5 and alias in n:
            return token
    return None


def _match_token(token: str, brand: str) -> str | None:
    """Classify one hyphen-separated piece of a name against a brand: exact, lookalike, typo or None."""
    kw_wrap = re.compile(rf"^{_KW}*{re.escape(brand)}{_KW}*$")
    if kw_wrap.match(token):
        return "exact"
    skeletons = _skeletons(token)
    if any(kw_wrap.match(sk) for sk in skeletons):
        return "lookalike"
    if len(brand) >= 5:
        for sk in skeletons:
            # try the raw token and the token without glued-on keywords (brand names can contain keywords: "pay")
            for cand in {sk, re.sub(rf"^{_KW}+|{_KW}+$", "", sk)}:
                if cand in COMMON_WORDS:
                    continue
                if cand and cand != brand and abs(len(cand) - len(brand)) <= 1 and _edit_distance(cand, brand) == 1:
                    return "typo"
    return None


def check_lookalike(url_or_host: str, claimed_brands: Iterable[str] = ()) -> Evidence:
    raw_host = hostname_of(url_or_host)
    ev = Evidence(tool="lookalike", target=raw_host)
    if not raw_host or is_ip_literal(raw_host):
        ev.ok = False
        ev.error = "not_a_domain"
        return ev

    host = _decode_host(raw_host)
    label, suffix, subs = _split_domain(host)
    sigs: list[Signal] = []
    found_brands: set[str] = set()

    # mixed or foreign scripts in the registrable label
    scripts = _scripts(label)
    if len(scripts) > 1:
        sigs.append(Signal(code="mixed_scripts", severity="high", message="The website name mixes letters from different alphabets, a trick used to fake a real name."))
    elif scripts and scripts != {"LATIN"} and any(c in _CONFUSABLES for c in label):
        sigs.append(Signal(code="lookalike_letters", severity="high", message="The website name uses letters from another alphabet that look like English ones."))

    label_tokens = [t for t in re.split(r"[-_]", label) if t]
    for brand in BRANDS:
        if is_official(host, brand):
            ev.data["official_brand"] = display_name(brand)
            continue
        hit = None
        for tok in label_tokens + ([label.replace("-", "")] if "-" in label else []):
            kind = _match_token(tok, brand)
            if kind:
                hit = (kind, tok)
                break
        if hit:
            kind, tok = hit
            found_brands.add(brand)
            if kind == "lookalike":
                sigs.append(Signal(code="lookalike_spelling", severity="high", message=f"'{tok}' imitates {display_name(brand)} with look-alike characters, but this is not {display_name(brand)}'s website."))
            elif kind == "typo":
                sigs.append(Signal(code="typosquat", severity="medium", message=f"'{tok}' is one typo away from {display_name(brand)}, but this is not {display_name(brand)}'s website."))
            else:
                sigs.append(Signal(code="brand_in_domain", severity="medium", message=f"The website name includes '{display_name(brand)}' but it is not {display_name(brand)}'s website."))
            continue
        # brand hiding in the subdomain: paypal.com.secure-login.top
        for sub in subs:
            for part in re.split(r"[-_]", sub):
                if _match_token(part, brand) == "exact":
                    found_brands.add(brand)
                    sigs.append(Signal(code="brand_in_subdomain", severity="high", message=f"'{display_name(brand)}' appears at the start of the address, but the real site is {registered_domain(host)}."))
                    break
            else:
                continue
            break

    # who the message says it is, versus where the link goes
    for claimed in claimed_brands:
        brand = resolve_brand(claimed)
        if brand and not is_official(host, brand):
            sigs.append(Signal(code="sender_domain_mismatch", severity="high", message=f"The message claims to be from {claimed}, but the link goes to {registered_domain(host)}, which is not {display_name(brand)}'s website."))
            ev.data.setdefault("claimed_mismatch", []).append(brand)
        elif brand and is_official(host, brand):
            ev.data.setdefault("claimed_match", []).append(brand)

    if suffix.rsplit(".", 1)[-1] in RISKY_TLDS:
        sigs.append(Signal(code="risky_tld", severity="low", message=f"The '.{suffix}' ending is cheap and often used for throwaway sites."))
    if len(subs) >= 4:
        sigs.append(Signal(code="deep_subdomains", severity="low", message="The address has many nested parts, which can push the real site name out of view."))
    if label.count("-") >= 3:
        sigs.append(Signal(code="hyphen_heavy", severity="low", message="The website name is stuffed with hyphens."))

    ev.signals = _dedupe(sigs)
    ev.data.update({"registered_domain": registered_domain(host), "brands_imitated": sorted(display_name(b) for b in found_brands)})
    return ev


def _dedupe(sigs: list[Signal]) -> list[Signal]:
    seen: set[tuple[str, str]] = set()
    out = []
    for s in sigs:
        key = (s.code, s.message)
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out
