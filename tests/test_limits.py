from app.api.limits import MAX_TRACKED_CLIENTS, DailyBudget, SlidingWindowLimiter
from app.api.uploads import sniff_image_mime


def test_window_allows_then_blocks_then_recovers():
    now = [0.0]
    lim = SlidingWindowLimiter(2, 60, clock=lambda: now[0])
    assert [lim.allow("a"), lim.allow("a"), lim.allow("a")] == [True, True, False]
    assert lim.allow("b") is True  # other clients are unaffected
    now[0] = 61
    assert lim.allow("a") is True


def test_retry_after_counts_down():
    now = [0.0]
    lim = SlidingWindowLimiter(1, 60, clock=lambda: now[0])
    lim.allow("a")
    now[0] = 20
    assert 39 <= lim.retry_after("a") <= 42


def test_memory_stays_bounded():
    lim = SlidingWindowLimiter(5, 60)
    for i in range(MAX_TRACKED_CLIENTS * 2):
        lim.allow(f"ip{i}")
    assert len(lim._hits) <= MAX_TRACKED_CLIENTS


def test_daily_budget_resets_on_a_new_day_and_refunds():
    day = ["2026-12-26"]
    b = DailyBudget(2, today=lambda: day[0])
    assert [b.take(), b.take(), b.take()] == [True, True, False]
    b.refund()
    assert b.take() is True
    day[0] = "2026-12-27"
    assert b.take() is True


def test_sniffing_by_content():
    assert sniff_image_mime(b"\x89PNG\r\n\x1a\nxxxx") == "image/png"
    assert sniff_image_mime(b"\xff\xd8\xff\xe0xxxx") == "image/jpeg"
    assert sniff_image_mime(b"RIFF\x00\x00\x00\x00WEBPVP8 ") == "image/webp"
    assert sniff_image_mime(b"GIF89a") is None
    assert sniff_image_mime(b"<svg onload=alert(1)>") is None
    assert sniff_image_mime(b"") is None
