import socket

import pytest

from app.net import safe_http
from app.net.safe_http import BlockedTargetError, ip_is_public, resolve_public


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.1", "169.254.169.254", "0.0.0.0",
        "100.64.0.1", "224.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1",
        "::ffff:169.254.169.254", "2002:7f00:1::1",
    ],
)
def test_non_public_ips_are_rejected(ip):
    assert ip_is_public(ip) is False


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"])
def test_public_ips_are_allowed(ip):
    assert ip_is_public(ip) is True


def _fake_getaddrinfo(ips):
    async def fake(self, host, port, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]

    return fake


async def test_resolve_public_returns_ip(monkeypatch):
    import asyncio

    monkeypatch.setattr(asyncio.get_running_loop().__class__, "getaddrinfo", _fake_getaddrinfo(["8.8.8.8"]))
    assert await resolve_public("example.com", 443) == "8.8.8.8"


async def test_resolve_blocks_private(monkeypatch):
    import asyncio

    monkeypatch.setattr(asyncio.get_running_loop().__class__, "getaddrinfo", _fake_getaddrinfo(["10.0.0.1"]))
    with pytest.raises(BlockedTargetError):
        await resolve_public("internal.example", 80)


async def test_resolve_blocks_when_any_answer_is_private(monkeypatch):
    """A name with one public and one private record must be refused (rebinding mix)."""
    import asyncio

    monkeypatch.setattr(asyncio.get_running_loop().__class__, "getaddrinfo", _fake_getaddrinfo(["8.8.8.8", "127.0.0.1"]))
    with pytest.raises(BlockedTargetError):
        await resolve_public("mixed.example", 80)


async def test_safe_client_refuses_localhost():
    client = safe_http.make_safe_client()
    with pytest.raises(BlockedTargetError):
        await client.get("http://127.0.0.1:9/")
    await client.aclose()


async def test_safe_client_refuses_metadata_ip():
    client = safe_http.make_safe_client()
    with pytest.raises(BlockedTargetError):
        await client.get("http://169.254.169.254/latest/meta-data/")
    await client.aclose()
