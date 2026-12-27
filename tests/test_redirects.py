import httpx
import pytest

from app.net.safe_http import BlockedTargetError
from app.pipeline.redirects import MAX_HOPS, trace_redirects
from app.pipeline.urlutil import hostname_of, normalize_url, registered_domain


def client_for(routes: dict):
    """routes maps url -> (status, location) or an exception to raise."""

    def handler(request: httpx.Request) -> httpx.Response:
        r = routes[str(request.url)]
        if isinstance(r, Exception):
            raise r
        status, location = r
        return httpx.Response(status, headers={"location": location} if location else {})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def codes(ev):
    return {s.code for s in ev.signals}


async def test_follows_chain_to_final_url():
    c = client_for({
        "https://bit.ly/abc": (301, "https://track.example.net/x"),
        "https://track.example.net/x": (302, "/landing"),
        "https://track.example.net/landing": (200, None),
    })
    ev = await trace_redirects("bit.ly/abc", c)
    assert ev.data["final_url"] == "https://track.example.net/landing"
    assert ev.data["hops"] == 2
    assert [h["status"] for h in ev.data["chain"]] == [301, 302, 200]
    assert {"link_shortener", "redirects_to_other_domain"} <= codes(ev)
    assert ev.ok


async def test_no_redirect_has_no_signals():
    ev = await trace_redirects("https://example.com", client_for({"https://example.com": (200, None)}))
    assert ev.data["hops"] == 0 and ev.signals == []


async def test_private_target_is_high_severity():
    c = client_for({"https://evil.example/": BlockedTargetError("x")})
    ev = await trace_redirects("https://evil.example/", c)
    assert [s.severity for s in ev.signals if s.code == "private_target"] == ["high"]


async def test_redirect_into_private_address_is_caught_on_the_hop():
    c = client_for({
        "https://ok.example/": (302, "http://169.254.169.254/latest"),
        "http://169.254.169.254/latest": BlockedTargetError("x"),
    })
    ev = await trace_redirects("https://ok.example/", c)
    assert "private_target" in codes(ev)
    assert ev.data["chain"][-1]["blocked"] is True


async def test_redirect_loop_stops():
    c = client_for({"https://loop.example/": (302, "https://loop.example/")})
    ev = await trace_redirects("https://loop.example/", c)
    assert "too_many_redirects" in codes(ev)
    assert len(ev.data["chain"]) == MAX_HOPS + 1


async def test_unreachable_marks_not_ok():
    c = client_for({"https://down.example/": httpx.ConnectError("boom")})
    ev = await trace_redirects("https://down.example/", c)
    assert ev.ok is False and ev.error == "ConnectError" and "unreachable" in codes(ev)


async def test_non_http_scheme_is_refused_without_a_request():
    c = client_for({"https://a.example/": (302, "file:///etc/passwd")})
    ev = await trace_redirects("https://a.example/", c)
    assert "bad_scheme" in codes(ev)
    assert all(h["url"].startswith("http") for h in ev.data["chain"])


async def test_odd_port_is_refused_without_a_request():
    ev = await trace_redirects("http://example.com:22/", client_for({}))
    assert "odd_port" in codes(ev)


async def test_ip_literal_and_http_signals():
    ev = await trace_redirects("http://93.184.216.34/pay", client_for({"http://93.184.216.34/pay": (200, None)}))
    assert {"ip_literal_host", "no_https"} <= codes(ev)


async def test_punycode_host_signal():
    ev = await trace_redirects("https://xn--pypal-4ve.com/", client_for({"https://xn--pypal-4ve.com/": (200, None)}))
    assert "punycode_host" in codes(ev)


async def test_many_redirects_signal():
    c = client_for({
        "https://a.example/": (302, "https://b.example/"), "https://b.example/": (302, "https://c.example/"),
        "https://c.example/": (302, "https://d.example/"), "https://d.example/": (200, None),
    })
    assert "many_redirects" in codes(await trace_redirects("https://a.example/", c))


def test_url_helpers():
    assert normalize_url("a.com/x") == "https://a.com/x"
    assert hostname_of("HTTP://User@Sub.Example.COM:8080/p") == "sub.example.com"
    assert registered_domain("login.secure.example.co.uk") == "example.co.uk"
    assert registered_domain("a.b.example.com") == "example.com"
    assert registered_domain("93.184.216.34") == "93.184.216.34"


async def test_no_https_signal_only_when_page_was_actually_fetched():
    blocked = await trace_redirects("http://evil.example/", client_for({"http://evil.example/": BlockedTargetError("x")}))
    assert "no_https" not in codes(blocked)
    odd = await trace_redirects("http://example.com:22/", client_for({}))
    assert "no_https" not in codes(odd)


async def test_dns_failure_is_reported_as_a_missing_website_name():
    c = client_for({"https://gone.example/": httpx.ConnectError("dns lookup failed for gone.example")})
    ev = await trace_redirects("https://gone.example/", c)
    assert ev.ok is False and ev.error == "dns_failed"
    assert [s.code for s in ev.signals] == ["domain_not_found"]


async def test_other_connection_errors_stay_generic():
    c = client_for({"https://down.example/": httpx.ConnectError("connection refused")})
    ev = await trace_redirects("https://down.example/", c)
    assert [s.code for s in ev.signals] == ["unreachable"]
