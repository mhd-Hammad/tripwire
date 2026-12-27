"""Evidence tool: how old is the domain, and who registered it (RDAP lookup).

Scam sites are usually on domains registered days or weeks ago.
"""

from __future__ import annotations

import asyncio
import re
import time
from datetime import datetime, timezone

import httpx

from app.pipeline.evidence import Evidence, Signal
from app.pipeline.urlutil import is_ip_literal, registered_domain

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
FALLBACK_URL = "https://rdap.org/domain/{domain}"  # public redirector, rate-limits quickly
CACHE_TTL_S = 6 * 3600
CACHE_MAX = 2000

# Registration facts about a domain change rarely, so they are cached in memory only.
_bootstrap: dict[str, str] | None = None
_bootstrap_lock = asyncio.Lock()
_cache: dict[str, tuple[float, Evidence]] = {}


def reset_caches() -> None:
    global _bootstrap
    _bootstrap = None
    _cache.clear()
# letters, digits, hyphens and dots only: keeps user input from changing the request path
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def _parse_dt(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _event_date(data: dict, action: str) -> datetime | None:
    for ev in data.get("events", []) or []:
        if isinstance(ev, dict) and ev.get("eventAction") == action:
            return _parse_dt(str(ev.get("eventDate", "")))
    return None


def _registrar(data: dict) -> str | None:
    for ent in data.get("entities", []) or []:
        if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
            try:
                for item in ent["vcardArray"][1]:
                    if item[0] == "fn":
                        return str(item[3])[:120]
            except (KeyError, IndexError, TypeError):
                return None
    return None


def age_signal(age_days: int) -> Signal | None:
    if age_days < 30:
        return Signal(code="domain_very_new", severity="high", message=f"The website name was registered only {age_days} days ago.")
    if age_days < 90:
        return Signal(code="domain_new", severity="medium", message=f"The website name was registered {age_days} days ago.")
    if age_days < 365:
        return Signal(code="domain_young", severity="low", message=f"The website name is under a year old ({age_days} days).")
    return None


async def _rdap_url(domain: str, client: httpx.AsyncClient) -> str:
    """Ask the registry directly (IANA bootstrap); fall back to the shared redirector."""
    global _bootstrap
    if _bootstrap is None:
        async with _bootstrap_lock:
            if _bootstrap is None:
                try:
                    r = await client.get(BOOTSTRAP_URL)
                    services = r.json()["services"]
                    _bootstrap = {t: urls[0] for tlds, urls in services for t in tlds if urls}
                except (httpx.HTTPError, ValueError, KeyError, TypeError, IndexError):
                    return FALLBACK_URL.format(domain=domain)  # try again on the next call
    base = _bootstrap.get(domain.rsplit(".", 1)[-1])
    if not base:
        return FALLBACK_URL.format(domain=domain)
    if not base.endswith("/"):
        base += "/"
    return f"{base}domain/{domain}"


async def check_domain_age(
    host: str,
    client: httpx.AsyncClient | None = None,
    now: datetime | None = None,
) -> Evidence:
    host = host.lower().rstrip(".")
    domain = registered_domain(host)
    ev = Evidence(tool="domain_age", target=domain)

    if not host or is_ip_literal(host):
        ev.ok = False
        ev.error = "not_a_domain"
        return ev
    if not _DOMAIN_RE.match(domain):
        ev.ok = False
        ev.error = "invalid_domain"
        return ev

    hit = _cache.get(domain)
    if hit and time.monotonic() - hit[0] < CACHE_TTL_S:
        return hit[1]

    own_client = client is None
    client = client or httpx.AsyncClient(timeout=8.0, follow_redirects=True, max_redirects=3)
    try:
        resp = await client.get(await _rdap_url(domain, client), headers={"Accept": "application/rdap+json"})
    except httpx.HTTPError as exc:
        ev.ok = False
        ev.error = type(exc).__name__
        return ev
    finally:
        if own_client:
            await client.aclose()

    if resp.status_code == 404:
        # Either the TLD has no RDAP service or the name is not registered: unknown, not a penalty.
        ev.ok = False
        ev.error = "no_rdap_data"
        return ev
    if resp.status_code != 200:
        ev.ok = False
        ev.error = f"http_{resp.status_code}"
        return ev

    try:
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError
    except ValueError:
        ev.ok = False
        ev.error = "bad_response"
        return ev

    registered = _event_date(data, "registration")
    expires = _event_date(data, "expiration")
    ev.data = {
        "domain": domain,
        "registered": registered.isoformat() if registered else None,
        "expires": expires.isoformat() if expires else None,
        "registrar": _registrar(data),
    }
    if registered is None:
        ev.ok = False
        ev.error = "no_registration_date"
        return ev

    age_days = ((now or datetime.now(timezone.utc)) - registered).days
    ev.data["age_days"] = age_days
    sig = age_signal(max(age_days, 0))
    if sig:
        ev.signals.append(sig)
    if len(_cache) >= CACHE_MAX:
        _cache.clear()
    _cache[domain] = (time.monotonic(), ev)  # only successful lookups are cached
    return ev
