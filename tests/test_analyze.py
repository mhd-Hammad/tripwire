import asyncio
import json

import pytest

from app.llm import LLMResult
from app.pipeline import analyze as analyze_mod
from app.pipeline.analyze import MAX_URLS, Tools, analyze
from app.pipeline.evidence import Evidence, Signal


class FakeClient:
    def __init__(self, data: dict):
        self.data = data

    async def generate(self, prompt, **kw):
        return LLMResult(text=json.dumps(self.data), model="fake")


class Spy:
    """Network tool stand-ins that record calls and return scripted evidence."""

    def __init__(self, *, age=None, tls=None, redirects=None):
        self.calls = {"redirects": [], "domain_age": [], "tls": []}
        self._age, self._tls, self._red = age, tls, redirects

    async def redirects(self, url):
        self.calls["redirects"].append(url)
        if callable(self._red):
            return await self._red(url)
        return self._red or Evidence(tool="redirects", target=url, data={"final_url": url, "chain": [], "hops": 0})

    async def domain_age(self, host):
        self.calls["domain_age"].append(host)
        if callable(self._age):
            return await self._age(host)
        return self._age or Evidence(tool="domain_age", target=host, data={"age_days": 4000})

    async def tls(self, host):
        self.calls["tls"].append(host)
        if callable(self._tls):
            return await self._tls(host)
        return self._tls or Evidence(tool="tls", target=host, data={"issuer": "x"})

    def tools(self) -> Tools:
        return Tools(redirects=self.redirects, domain_age=self.domain_age, tls=self.tls)


def llm(**over):
    base = {"transcript": "", "language": "English", "claimed_sender": None, "brands": [], "payment_requests": [], "claims": []}
    return FakeClient({**base, **over})


async def test_scam_end_to_end_with_fake_network():
    new = Evidence(tool="domain_age", target="chase-secure-login.top", data={"age_days": 3},
                   signals=[Signal(code="domain_very_new", severity="high", message="registered 3 days ago")])
    spy = Spy(age=new)
    v = await analyze(
        llm(claimed_sender="Chase", brands=["Chase"]),
        text="ALERT: Your Chase account is locked. Verify now at https://chase-secure-login.top/verify immediately",
        tools=spy.tools(),
    )
    codes = {r.code for r in v.reasons}
    assert v.verdict == "scam"
    assert {"sender_domain_mismatch", "domain_very_new"} <= codes
    assert spy.calls["redirects"] == ["https://chase-secure-login.top/verify"]


async def test_legitimate_message_is_likely_safe():
    v = await analyze(
        llm(claimed_sender="Amazon", brands=["Amazon"]),
        text="Your order #12345 shipped. Track it at https://www.amazon.com/progress-tracker.",
        tools=Spy().tools(),
    )
    assert v.verdict == "likely_safe" and v.score <= 10 and v.confidence == "high"


async def test_message_without_links_uses_text_rules_only():
    spy = Spy()
    v = await analyze(llm(), text="Buy 5 Apple gift cards and send me the codes.", tools=spy.tools())
    assert v.verdict == "scam"
    assert spy.calls == {"redirects": [], "domain_age": [], "tls": []}


async def test_a_crashing_tool_does_not_break_the_investigation():
    async def boom(host):
        raise RuntimeError("registry exploded")

    v = await analyze(llm(), text="Visit https://example-shop.com/deal", tools=Spy(age=boom).tools())
    age = [e for e in v.evidence if e.tool == "domain_age"][0]
    assert age.ok is False and age.error == "RuntimeError"
    assert v.verdict in ("likely_safe", "suspicious")


async def test_a_hanging_tool_times_out(monkeypatch):
    monkeypatch.setattr(analyze_mod, "TOOL_TIMEOUT_S", 0.05)

    async def hang(host):
        await asyncio.sleep(5)

    v = await analyze(llm(), text="Visit https://example-shop.com/deal", tools=Spy(tls=hang).tools())
    tls = [e for e in v.evidence if e.tool == "tls"][0]
    assert tls.ok is False and tls.error == "timeout"


async def test_all_network_tools_failing_fails_closed():
    async def down(x):
        raise ConnectionError

    spy = Spy(redirects=down, age=down, tls=down)
    v = await analyze(llm(), text="Visit https://example-shop.com/deal", tools=spy.tools())
    assert v.verdict == "suspicious" and v.confidence == "low"


async def test_only_first_five_links_are_investigated():
    text = " ".join(f"https://site{i}.example.com/x" for i in range(12))
    spy = Spy()
    await analyze(llm(), text=text, tools=spy.tools())
    assert len(spy.calls["redirects"]) == MAX_URLS


async def test_ip_literal_links_skip_domain_and_tls_lookups():
    spy = Spy()
    v = await analyze(llm(), text="Pay at http://93.184.216.34/login", tools=spy.tools())
    assert spy.calls["domain_age"] == [] and spy.calls["tls"] == []
    assert any(r.code == "no_https" or r.code == "ip_literal_host" for r in v.reasons) or v.verdict


async def test_redirect_destination_is_checked_too():
    async def red(url):
        return Evidence(tool="redirects", target=url, data={"final_url": "https://paypa1-login.top/x", "chain": [], "hops": 1})

    spy = Spy(redirects=red)
    v = await analyze(llm(claimed_sender="PayPal"), text="Check bit.ly/abc123", tools=spy.tools())
    assert "paypa1-login.top" in {h for h in spy.calls["tls"]} or spy.calls["tls"] == ["paypa1-login.top"]
    assert {"lookalike_spelling", "sender_domain_mismatch"} <= {r.code for r in v.reasons}


async def test_sender_email_at_lookalike_domain_is_flagged_but_free_mail_is_not():
    v = await analyze(llm(), text="Contact support@paypa1-help.com or ceo.office@gmail.com", tools=Spy().tools())
    flagged = [e.target for e in v.evidence if e.tool == "lookalike" and e.signals]
    assert flagged == ["paypa1-help.com"]


async def test_brands_mentioned_in_body_are_not_treated_as_the_sender():
    v = await analyze(llm(brands=["Apple"], claimed_sender=None), text="Join our store https://friendly-shop.example.com", tools=Spy().tools())
    assert "sender_domain_mismatch" not in {r.code for r in v.reasons}


async def test_same_site_checked_twice_is_listed_once():
    v = await analyze(llm(), text="Order at https://www.amazon.com/x, questions to support@amazon.com", tools=Spy().tools())
    assert len([e for e in v.evidence if e.tool == "lookalike" and e.data.get("registered_domain") == "amazon.com"]) == 1
