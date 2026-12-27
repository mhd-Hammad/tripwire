"""Evidence tool: follow a link's redirects and report where it really goes."""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit

import httpx

from app.net.safe_http import BlockedTargetError, make_safe_client
from app.pipeline.evidence import Evidence, Signal
from app.pipeline.urlutil import (
    SHORTENER_DOMAINS,
    hostname_of,
    is_ip_literal,
    normalize_url,
    registered_domain,
)

MAX_HOPS = 8
_REDIRECT_CODES = {301, 302, 303, 307, 308}
_ALLOWED_PORTS = {None, 80, 443, 8080, 8443}


async def trace_redirects(url: str, client: httpx.AsyncClient | None = None) -> Evidence:
    start = normalize_url(url)
    ev = Evidence(tool="redirects", target=start)
    own_client = client is None
    client = client or make_safe_client()
    chain: list[dict] = []
    current = start

    try:
        for _ in range(MAX_HOPS + 1):
            parts = urlsplit(current)
            if parts.scheme not in ("http", "https") or parts.hostname is None:
                ev.signals.append(Signal(code="bad_scheme", severity="medium", message="The link uses an unusual protocol."))
                break
            try:
                port = parts.port
            except ValueError:
                port = -1
            if port not in _ALLOWED_PORTS:
                ev.signals.append(Signal(code="odd_port", severity="medium", message=f"The link uses an unusual port ({port})."))
                break

            try:
                async with client.stream("GET", current) as resp:
                    status = resp.status_code
                    location = resp.headers.get("location")
            except BlockedTargetError:
                ev.signals.append(Signal(
                    code="private_target", severity="high",
                    message="The link points to a private or internal address, which a real public site would not use.",
                ))
                chain.append({"url": current, "status": None, "blocked": True})
                break
            except httpx.HTTPError as exc:
                chain.append({"url": current, "status": None})
                ev.ok = False
                if "dns lookup failed" in str(exc):
                    ev.error = "dns_failed"
                    ev.signals.append(Signal(
                        code="domain_not_found", severity="low",
                        message="This website name does not exist (or has been taken down). Scam sites are often removed within days.",
                    ))
                else:
                    ev.error = type(exc).__name__
                    ev.signals.append(Signal(code="unreachable", severity="low", message="The link could not be reached, so its destination is unknown."))
                break

            chain.append({"url": current, "status": status})
            if status in _REDIRECT_CODES and location:
                current = urljoin(current, location)
                continue
            break
        else:
            ev.signals.append(Signal(code="too_many_redirects", severity="medium", message=f"The link redirects more than {MAX_HOPS} times."))
    finally:
        if own_client:
            await client.aclose()

    final = chain[-1]["url"] if chain else start
    ev.data = {"chain": chain, "final_url": final, "hops": max(len(chain) - 1, 0)}
    _add_signals(ev, start, final)
    return ev


def _add_signals(ev: Evidence, start: str, final: str) -> None:
    start_host, final_host = hostname_of(start), hostname_of(final)
    sigs = ev.signals

    if start_host in SHORTENER_DOMAINS:
        sigs.append(Signal(code="link_shortener", severity="low", message="A link shortener hides the real destination."))
    if is_ip_literal(final_host):
        sigs.append(Signal(code="ip_literal_host", severity="medium", message="The link uses a raw IP address instead of a website name."))
    if any(label.startswith("xn--") for label in final_host.split(".")):
        sigs.append(Signal(code="punycode_host", severity="medium", message="The site name uses look-alike international characters."))
    if ev.data["hops"] >= 3:
        sigs.append(Signal(code="many_redirects", severity="low", message=f"The link passes through {ev.data['hops']} redirects."))
    if registered_domain(start_host) != registered_domain(final_host) and ev.data["hops"] > 0:
        sigs.append(Signal(
            code="redirects_to_other_domain", severity="info",
            message=f"The link starts at {registered_domain(start_host)} but ends at {registered_domain(final_host)}.",
        ))
    fetched = bool(ev.data["chain"]) and ev.data["chain"][-1].get("status") is not None
    if final.startswith("http://") and fetched:
        sigs.append(Signal(code="no_https", severity="low", message="The final page is not encrypted (plain http)."))
