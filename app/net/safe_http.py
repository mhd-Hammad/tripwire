"""HTTP client that refuses to connect to private or internal addresses (SSRF guard).

Tripwire fetches links chosen by strangers. Without this guard, a message could point
the server at cloud metadata (169.254.169.254), localhost services or the internal network.

The check happens at connect time, on the exact IP the socket uses, so DNS rebinding
(a name that resolves to a public IP once and a private IP the next time) cannot get past it.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket

import httpcore
import httpx


class BlockedTargetError(Exception):
    """The target resolves to an address we refuse to connect to."""


def ip_is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr.sixtofour is not None or addr.teredo is not None:
            return False  # tunnelled forms can hide private IPv4 targets
    return addr.is_global and not addr.is_multicast


async def resolve_public(host: str, port: int) -> str:
    """Resolve host and return one IP, only if every resolved address is public."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise httpcore.ConnectError(f"dns lookup failed for {host}") from exc
    ips = [info[4][0] for info in infos]
    if not ips:
        raise httpcore.ConnectError(f"no address for {host}")
    bad = [ip for ip in ips if not ip_is_public(ip)]
    if bad:
        raise BlockedTargetError(f"{host} resolves to a non-public address")
    return ips[0]


class _SafeBackend(httpcore.AnyIOBackend):
    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        ip = await resolve_public(host, port)
        # connect to the vetted IP; TLS still uses the original hostname for SNI and verification
        return await super().connect_tcp(ip, port, timeout, local_address, socket_options)

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise BlockedTargetError("unix sockets are not allowed")


class _SafeTransport(httpx.AsyncHTTPTransport):
    def __init__(self) -> None:
        super().__init__(trust_env=False)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(),
            max_connections=20,
            max_keepalive_connections=0,
            keepalive_expiry=0,
            network_backend=_SafeBackend(),
        )


def make_safe_client(timeout_s: float = 5.0) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=_SafeTransport(),
        timeout=timeout_s,
        follow_redirects=False,  # callers follow redirects themselves so every hop is checked
        headers={"User-Agent": "TripwireBot/0.1 (scam link analysis)"},
    )
