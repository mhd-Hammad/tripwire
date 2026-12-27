import asyncio
import json
import time

import pytest
from fastapi.testclient import TestClient

from app import live
from app.config import Settings
from app.live import ALERTS, LiveSession
from app.main import create_app
from tests.test_analyze import Spy
from tests.test_api import FakeLLM

TECH_CALL = [
    "Hello, this is Mike from Microsoft Windows technical support.",
    "We have detected a serious virus on your computer and hackers are accessing your bank account.",
    "Please do not turn off your computer, this is very urgent.",
    "I need you to install AnyDesk so I can remove the virus remotely.",
    "You can pay with Google Play gift cards, go to the store and buy three cards.",
    "Then read me the numbers on the back of the cards.",
    "Please do not tell your bank or your family, they might interfere with the fix.",
]
CHAT = ["Hey, are you coming to dinner on Friday?", "I booked the ramen place for seven.", "Let me know if you need a ride."]


def make(llm=None, **settings):
    return TestClient(create_app(settings=Settings(**settings), llm=llm or FakeLLM(), tools=Spy().tools()))


def say(ws, line, alerts):
    """Send one line and return its update. Alerts that arrive on the way are added to `alerts`."""
    ws.send_json({"type": "text", "text": line})
    while True:
        msg = ws.receive_json()
        if msg["type"] == "alert":
            alerts.append(msg)
        elif msg["type"] == "update":
            return msg


def drain_until(ws, kind):
    seen = []
    while True:
        msg = ws.receive_json()
        seen.append(msg)
        if msg["type"] == kind:
            return seen


# ---- the session logic on its own

def test_score_climbs_as_the_caller_reveals_more():
    s = LiveSession(llm=None)  # type: ignore[arg-type]
    scores = []
    for line in TECH_CALL:
        s.add(line)
        scores.append(s.verdict().score)
    assert scores == sorted(scores) and scores[0] == 0 and scores[-1] >= 70
    assert s.verdict().verdict == "scam"


def test_a_normal_conversation_stays_safe():
    s = LiveSession(llm=None)  # type: ignore[arg-type]
    for line in CHAT:
        s.add(line)
    v = s.verdict()
    assert v.verdict == "likely_safe" and v.score < 20 and s.new_alerts(v) == []


def test_each_alert_fires_once_and_only_for_weighty_findings():
    s = LiveSession(llm=None)  # type: ignore[arg-type]
    fired = []
    for line in TECH_CALL:
        s.add(line)
        fired += [a["code"] for a in s.new_alerts(s.verdict())]
    assert len(fired) == len(set(fired))
    assert {"tech_support_scare", "remote_access", "pay_gift_card", "secrecy"} <= set(fired)
    assert "urgency" not in fired  # a low-weight finding is not worth interrupting the call for


def test_every_alert_has_a_headline_and_advice():
    assert all(title and advice for title, advice in ALERTS.values())


def test_input_limits():
    s = LiveSession(llm=None)  # type: ignore[arg-type]
    assert s.add("x" * 5000) and len(s.segments[0]) == live.MAX_SEGMENT_CHARS
    assert s.add("   ") is False
    s.chars = live.MAX_TRANSCRIPT_CHARS
    assert s.add("one more") is False


def test_ai_pass_is_rate_limited_and_capped(monkeypatch):
    s = LiveSession(llm=None)  # type: ignore[arg-type]
    s.add("a" * 100)
    assert s.ai_due()
    s.ai_last_at = time.monotonic()
    assert not s.ai_due()  # too soon
    s.ai_last_at = 0
    s.ai_calls = live.AI_MAX_CALLS
    assert not s.ai_due()  # per-session cap
    s.ai_calls, s.ai_running = 0, True
    assert not s.ai_due()  # one at a time


async def test_ai_pass_adds_tactics_and_keeps_them():
    llm = FakeLLM({"tactics": ["advance_fee"], "claimed_sender": "Microsoft Support", "brands": ["Microsoft"]})
    s = LiveSession(llm=llm)  # type: ignore[arg-type]
    s.add("You must pay a fee first to claim your refund and not tell anyone")
    assert await s.refresh_ai() is True
    assert s.tactics == ["advance_fee"] and s.sender == "Microsoft Support"
    s.llm = FakeLLM({"tactics": []})  # a later quiet stretch does not erase what was noticed
    await s.refresh_ai()
    assert s.tactics == ["advance_fee"]


async def test_ai_failure_leaves_the_fixed_rules_working():
    s = LiveSession(llm=FakeLLM(error=RuntimeError("down")))  # type: ignore[arg-type]
    s.add("Please do not turn off your computer, this is very urgent.")
    assert await s.refresh_ai() is False
    assert s.verdict().score > 0 and s.ai_running is False


# ---- over a real WebSocket

def test_a_scam_call_raises_alerts_and_ends_with_a_verdict():
    with make() as c, c.websocket_connect("/ws/live") as ws:
        assert ws.receive_json()["type"] == "ready"
        updates, alerts = [], []
        for line in TECH_CALL:
            updates.append(say(ws, line, alerts))
        ws.send_json({"type": "stop"})
        rest = drain_until(ws, "ended")
        alerts += [m for m in rest if m["type"] == "alert"]
        ended = rest[-1]
    scores = [u["score"] for u in updates]
    assert scores == sorted(scores) and scores[-1] >= 70
    assert ended["verdict"]["verdict"] == "scam"
    assert ended["verdict"]["explanation"]["steps"] and "Scam report" in ended["verdict"]["explanation"]["report_draft"]
    assert ended["verdict"]["scam_type"]["id"] == "tech_support"
    assert {"remote_access", "pay_gift_card"} <= {a["code"] for a in alerts}


def test_alert_frames_arrive_right_after_the_update_that_caused_them():
    with make() as c, c.websocket_connect("/ws/live") as ws:
        ws.receive_json()
        ws.send_json({"type": "text", "text": "You can pay with Google Play gift cards, buy three cards and read me the numbers on the back."})
        first, second = ws.receive_json(), ws.receive_json()
    assert first["type"] == "update" and second["type"] == "alert" and second["code"] == "pay_gift_card"
    assert "Hang up" in second["advice"]


def test_ai_tactics_flow_into_live_updates():
    llm = FakeLLM({"tactics": ["advance_fee", "emotional_money_request"]})
    live.AI_REFRESH_S = 0
    try:
        with make(llm) as c, c.websocket_connect("/ws/live") as ws:
            ws.receive_json()
            ws.send_json({"type": "text", "text": "Dear friend I am stranded overseas and need you to pay a fee so I can send you the money, please keep it quiet."})
            got = []
            for _ in range(6):
                msg = ws.receive_json()
                got.append(msg)
                if msg["type"] == "update" and msg["tactics"]:
                    break
            ws.send_json({"type": "stop"})
    finally:
        live.AI_REFRESH_S = 7.0
    assert any(m["type"] == "update" and "advance_fee" in m["tactics"] for m in got)


def test_junk_frames_do_not_break_the_session():
    with make() as c, c.websocket_connect("/ws/live") as ws:
        ws.receive_json()
        ws.send_text("not json")
        ws.send_json(["a list"])
        ws.send_json({"type": "text", "text": 5})
        ws.send_json({"type": "text", "text": "Hello there, is this the plumber?"})
        assert ws.receive_json()["type"] == "update"


def test_binary_frame_ends_the_session_quietly():
    with make() as c, c.websocket_connect("/ws/live") as ws:
        ws.receive_json()
        ws.send_bytes(b"\x00\x01")
        assert ws.receive_json()["type"] == "ended"


def test_a_page_on_another_site_cannot_open_the_socket():
    from starlette.websockets import WebSocketDisconnect

    with make() as c:
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect("/ws/live", headers={"origin": "https://evil.example"}) as ws:
                ws.receive_json()


def test_same_origin_is_accepted():
    with make() as c, c.websocket_connect("/ws/live", headers={"origin": "http://testserver", "host": "testserver"}) as ws:
        assert ws.receive_json()["type"] == "ready"


def test_only_one_live_session_per_person():
    from starlette.websockets import WebSocketDisconnect

    with make() as c, c.websocket_connect("/ws/live") as first:
        first.receive_json()
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect("/ws/live") as second:
                second.receive_json()


def test_the_slot_is_released_when_a_call_ends():
    with make() as c:
        with c.websocket_connect("/ws/live") as ws:
            ws.receive_json()
            ws.send_json({"type": "stop"})
            drain_until(ws, "ended")
        with c.websocket_connect("/ws/live") as ws2:
            assert ws2.receive_json()["type"] == "ready"


def test_sessions_obey_the_rate_limit_and_the_daily_cap():
    from starlette.websockets import WebSocketDisconnect

    with make(daily_cap=1) as c:
        with c.websocket_connect("/ws/live") as ws:
            ws.receive_json()
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect("/ws/live") as ws:
                ws.receive_json()


def test_idle_sessions_are_closed(monkeypatch):
    monkeypatch.setattr(live, "IDLE_TIMEOUT_S", 0.2)
    with make() as c, c.websocket_connect("/ws/live") as ws:
        ws.receive_json()
        msgs = drain_until(ws, "ended")
    assert any(m["type"] == "notice" for m in msgs)


def test_the_page_and_csp_allow_the_socket_to_the_same_host_only():
    with make() as c:
        r = c.get("/live")
        csp = r.headers["content-security-policy"]
    assert r.status_code == 200
    assert "ws://testserver" in csp and "wss://testserver" in csp and "connect-src 'self' ws://" in csp
    assert "'unsafe-inline'" not in csp
