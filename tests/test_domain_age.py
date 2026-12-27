from datetime import datetime, timezone

import httpx
import pytest

from app.pipeline import domain_age
from app.pipeline.domain_age import age_signal, check_domain_age


@pytest.fixture(autouse=True)
def _fresh_caches():
    domain_age.reset_caches()
    yield
    domain_age.reset_caches()

NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)


def rdap(registered: str | None, registrar: str | None = "Example Registrar Inc") -> dict:
    events = [{"eventAction": "expiration", "eventDate": "2027-12-01T00:00:00Z"}]
    if registered:
        events.append({"eventAction": "registration", "eventDate": registered})
    ents = []
    if registrar:
        ents.append({"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", registrar]]]})
    return {"events": events, "entities": ents}


def client_returning(resp: httpx.Response | Exception):
    seen: list[str] = []

    def handler(request: httpx.Request):
        seen.append(str(request.url))
        if isinstance(resp, Exception):
            raise resp
        return resp

    c = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    c.seen = seen  # type: ignore[attr-defined]
    return c


@pytest.mark.parametrize(
    "days,code,severity",
    [(0, "domain_very_new", "high"), (29, "domain_very_new", "high"), (30, "domain_new", "medium"),
     (89, "domain_new", "medium"), (90, "domain_young", "low"), (364, "domain_young", "low")],
)
def test_age_buckets(days, code, severity):
    s = age_signal(days)
    assert (s.code, s.severity) == (code, severity)


def test_old_domain_has_no_signal():
    assert age_signal(365) is None
    assert age_signal(9000) is None


async def test_new_domain_flagged_and_registrar_reported():
    c = client_returning(httpx.Response(200, json=rdap("2026-12-10T00:00:00Z")))
    ev = await check_domain_age("login.paypa1-secure.top", c, now=NOW)
    assert ev.ok and ev.data["age_days"] == 16
    assert ev.data["registrar"] == "Example Registrar Inc"
    assert ev.target == "paypa1-secure.top"  # queried the registrable domain, not the subdomain
    assert [s.code for s in ev.signals] == ["domain_very_new"]


async def test_old_domain_is_clean():
    c = client_returning(httpx.Response(200, json=rdap("1995-08-14T04:00:00Z")))
    ev = await check_domain_age("example.com", c, now=NOW)
    assert ev.ok and ev.signals == [] and ev.data["age_days"] > 10000


async def test_404_means_unknown_not_suspicious():
    ev = await check_domain_age("example.pk", client_returning(httpx.Response(404)), now=NOW)
    assert ev.ok is False and ev.error == "no_rdap_data" and ev.signals == []


async def test_network_error_is_reported_without_signal():
    ev = await check_domain_age("example.com", client_returning(httpx.ConnectTimeout("t")), now=NOW)
    assert ev.ok is False and ev.error == "ConnectTimeout" and ev.signals == []


async def test_missing_registration_date_is_unknown():
    ev = await check_domain_age("example.com", client_returning(httpx.Response(200, json=rdap(None))), now=NOW)
    assert ev.ok is False and ev.error == "no_registration_date" and ev.signals == []


async def test_garbage_body_is_handled():
    ev = await check_domain_age("example.com", client_returning(httpx.Response(200, text="<html>nope")), now=NOW)
    assert ev.ok is False and ev.error == "bad_response"


async def test_future_registration_date_does_not_crash():
    ev = await check_domain_age("example.com", client_returning(httpx.Response(200, json=rdap("2027-06-01T00:00:00Z"))), now=NOW)
    assert ev.ok and [s.code for s in ev.signals] == ["domain_very_new"]


@pytest.mark.parametrize("host", ["93.184.216.34", "", "exa mple.com", "a.com/../../etc", "x" * 300 + ".com", "localhost"])
async def test_bad_hosts_never_reach_the_network(host):
    c = client_returning(httpx.Response(200, json=rdap("2020-01-01T00:00:00Z")))
    ev = await check_domain_age(host, c, now=NOW)
    assert ev.ok is False and c.seen == []


async def test_uses_registry_from_bootstrap_and_caches_result():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if "iana.org" in str(request.url):
            return httpx.Response(200, json={"services": [[["top"], ["https://rdap.example-registry.test/top/"]]]})
        return httpx.Response(200, json=rdap("2026-12-20T00:00:00Z"))

    c = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    a = await check_domain_age("bad-site.top", c, now=NOW)
    b = await check_domain_age("www.bad-site.top", c, now=NOW)
    assert seen == ["https://data.iana.org/rdap/dns.json", "https://rdap.example-registry.test/top/domain/bad-site.top"]
    assert a.signals and b is a  # second call served from memory, no new requests


async def test_unknown_tld_falls_back_to_redirector():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if "iana.org" in str(request.url):
            return httpx.Response(200, json={"services": []})
        return httpx.Response(404)

    c = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await check_domain_age("example.zz", c, now=NOW)
    assert seen[-1] == "https://rdap.org/domain/example.zz"


async def test_bootstrap_failure_falls_back_and_retries_next_time():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if "iana.org" in str(request.url):
            calls["n"] += 1
            return httpx.Response(500)
        return httpx.Response(404)

    c = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await check_domain_age("a-site.com", c, now=NOW)
    await check_domain_age("b-site.com", c, now=NOW)
    assert calls["n"] == 2


async def test_failed_lookups_are_not_cached():
    responses = [httpx.Response(429), httpx.Response(200, json=rdap("2020-01-01T00:00:00Z"))]
    c = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: responses.pop(0) if "iana" not in str(r.url) else httpx.Response(500)))
    first = await check_domain_age("flaky.com", c, now=NOW)
    second = await check_domain_age("flaky.com", c, now=NOW)
    assert first.ok is False and second.ok is True
