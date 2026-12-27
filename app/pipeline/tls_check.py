"""Evidence tool: does the site present a valid certificate for its name, and how fresh is it?

The connection goes through the same public-address guard as the redirect tracer.
"""

from __future__ import annotations

import asyncio
import ssl
from datetime import datetime, timezone

import httpcore

from app.net.safe_http import BlockedTargetError, resolve_public
from app.pipeline.evidence import Evidence, Signal
from app.pipeline.urlutil import is_ip_literal

CONNECT_TIMEOUT_S = 8.0


def _flatten(name) -> dict[str, str]:
    out: dict[str, str] = {}
    for rdn in name or ():
        for key, value in rdn:
            out[key] = value
    return out


def classify_verify_error(exc: ssl.SSLCertVerificationError) -> Signal:
    msg = (exc.verify_message or str(exc)).lower()
    if msg.strip() in ("self-signed certificate", "self signed certificate"):
        return Signal(code="tls_self_signed", severity="high", message="The site uses a self-signed certificate, so nobody vouches for its identity.")
    if "hostname mismatch" in msg or "ip address mismatch" in msg:
        return Signal(code="tls_name_mismatch", severity="high", message="The site's certificate was issued for a different website name.")
    if "expired" in msg:
        return Signal(code="tls_expired", severity="medium", message="The site's security certificate has expired.")
    return Signal(code="tls_untrusted", severity="medium", message="The site's security certificate is not trusted by browsers.")


def analyze_cert(cert: dict, now: datetime) -> tuple[dict, list[Signal]]:
    """Pure function over the dict returned by SSLSocket.getpeercert()."""
    issuer = _flatten(cert.get("issuer"))
    subject = _flatten(cert.get("subject"))
    not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc)
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    age_days = (now - not_before).days
    data = {
        "issuer": issuer.get("organizationName") or issuer.get("commonName"),
        "subject": subject.get("commonName"),
        "names": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:20],
        "issued": not_before.isoformat(),
        "expires": not_after.isoformat(),
        "cert_age_days": age_days,
        "days_left": (not_after - now).days,
    }
    signals: list[Signal] = []
    if age_days < 7:
        signals.append(Signal(code="tls_cert_brand_new", severity="low", message=f"The site's certificate was issued only {max(age_days, 0)} days ago."))
    return data, signals


async def check_tls(
    host: str,
    port: int = 443,
    *,
    ssl_context: ssl.SSLContext | None = None,
    now: datetime | None = None,
) -> Evidence:
    host = host.lower().rstrip(".")
    ev = Evidence(tool="tls", target=f"{host}:{port}")
    if not host or is_ip_literal(host):
        ev.ok = False
        ev.error = "not_a_domain"
        return ev

    ctx = ssl_context or ssl.create_default_context()
    writer = None
    try:
        ip = await resolve_public(host, port)
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host),
            timeout=CONNECT_TIMEOUT_S,
        )
        ssl_obj = writer.get_extra_info("ssl_object")
        cert = ssl_obj.getpeercert()
        data, signals = analyze_cert(cert, now or datetime.now(timezone.utc))
        data["protocol"] = ssl_obj.version()
        ev.data, ev.signals = data, signals
    except BlockedTargetError:
        ev.ok = False
        ev.error = "private_target"
        ev.signals.append(Signal(code="private_target", severity="high", message="The site name points to a private or internal address."))
    except ssl.SSLCertVerificationError as exc:
        ev.data = {"verify_error": (exc.verify_message or str(exc))[:200]}
        ev.signals.append(classify_verify_error(exc))
    except (ssl.SSLError, OSError, asyncio.TimeoutError, httpcore.ConnectError) as exc:
        # refused, reset, timeout, no TLS on this port: unknown, not evidence of a scam
        ev.ok = False
        ev.error = type(exc).__name__
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (ssl.SSLError, OSError):
                pass
    return ev
