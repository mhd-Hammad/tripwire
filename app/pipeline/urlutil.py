"""URL helpers shared by the evidence tools."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

# Enough multi-part public suffixes for common cases, without a network-fetched list.
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.in", "net.in",
    "co.jp", "com.br", "com.cn", "com.mx", "co.za", "com.pk", "com.sg", "com.tr", "com.ar",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "s.id", "t.ly", "lnkd.in", "bit.do", "v.gd", "qr.ae",
}


def normalize_url(url: str) -> str:
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    return url


def hostname_of(url: str) -> str:
    try:
        return (urlsplit(normalize_url(url)).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    """Approximate registrable domain: example.co.uk for a.b.example.co.uk."""
    host = host.lower().rstrip(".")
    if not host or is_ip_literal(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])
