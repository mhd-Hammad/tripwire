import pytest

from app.models import ExtractedClaims
from app.pipeline.evidence import Evidence, Signal
from app.pipeline.scoring import SCAM_AT, SUSPICIOUS_AT, combine, score, weight_of


def ev(tool: str, *codes: tuple[str, str], ok: bool = True, error: str | None = None) -> Evidence:
    return Evidence(tool=tool, target="t", ok=ok, error=error, signals=[Signal(code=c, severity=s, message=f"{c} happened") for c, s in codes])


CLAIMS = ExtractedClaims(transcript="x")
LINKED = ExtractedClaims(transcript="x", urls=["https://a.example"])


def test_combine_is_bounded_and_monotonic():
    assert combine([]) == 0
    assert combine([50]) == 50
    assert combine([50, 50]) == 75
    assert combine([30, 30, 30]) < combine([30, 30, 30, 30]) <= 100
    assert combine([100, 100]) == 100
    assert combine([-5, 250]) == 100  # out-of-range weights are clamped, not trusted


def test_no_signals_is_likely_safe_with_high_confidence():
    v = score(CLAIMS, [ev("message_rules")])
    assert (v.verdict, v.score, v.confidence) == ("likely_safe", 0, "high")


def test_gift_card_demand_alone_is_a_scam():
    v = score(CLAIMS, [ev("message_rules", ("pay_gift_card", "high"))])
    assert v.verdict == "scam" and v.score >= SCAM_AT


def test_weak_signals_alone_stay_below_suspicious():
    v = score(CLAIMS, [ev("message_rules", ("urgency", "low"), ("callback_request", "low"))])
    assert v.verdict == "likely_safe" and v.score < SUSPICIOUS_AT


def test_many_weak_and_medium_signals_add_up():
    v = score(CLAIMS, [ev("message_rules", ("urgency", "low"), ("threat_or_arrest", "medium"), ("too_good_to_be_true", "medium"), ("secrecy", "medium"))])
    assert v.verdict == "suspicious"


def test_a_new_domain_alone_is_not_a_scam():
    v = score(LINKED, [ev("domain_age", ("domain_new", "medium")), ev("redirects")])
    assert v.verdict == "likely_safe"


def test_new_domain_plus_brand_imitation_is_a_scam():
    v = score(LINKED, [ev("domain_age", ("domain_very_new", "high")), ev("lookalike", ("lookalike_spelling", "high"))])
    assert v.verdict == "scam"


def test_same_signal_from_several_links_counts_once():
    one = score(LINKED, [ev("lookalike", ("risky_tld", "low"))])
    many = score(LINKED, [ev("lookalike", ("risky_tld", "low")) for _ in range(5)])
    assert one.score == many.score


def test_fail_closed_when_links_could_not_be_checked():
    failed = [ev("redirects", ok=False, error="ConnectError"), ev("domain_age", ok=False, error="timeout"), ev("tls", ok=False, error="timeout")]
    v = score(LINKED, failed)
    assert v.verdict == "suspicious" and v.confidence == "low"
    assert any("could not be checked" in c for c in v.caveats)


def test_checked_links_with_no_findings_are_safe():
    v = score(LINKED, [ev("redirects"), ev("domain_age"), ev("tls")])
    assert v.verdict == "likely_safe" and not v.caveats


def test_one_working_tool_is_enough_to_avoid_fail_closed():
    v = score(LINKED, [ev("redirects", ok=False, error="x"), ev("domain_age"), ev("tls", ok=False, error="x")])
    assert v.verdict == "likely_safe"


def test_degraded_extraction_lowers_confidence_and_says_so():
    v = score(ExtractedClaims(transcript="x", degraded=True), [])
    assert v.confidence == "low" and v.caveats


def test_reasons_are_sorted_strongest_first_and_capped():
    sigs = [("urgency", "low"), ("pay_gift_card", "high"), ("secrecy", "medium"), ("callback_request", "low"),
            ("threat_or_arrest", "medium"), ("too_good_to_be_true", "medium"), ("risky_tld", "low"), ("pay_p2p", "medium")]
    v = score(CLAIMS, [ev("message_rules", *sigs)])
    assert v.reasons[0].code == "pay_gift_card"
    assert len(v.reasons) == 6
    assert [r.weight for r in v.reasons] == sorted([r.weight for r in v.reasons], reverse=True)


def test_info_signals_do_not_move_the_score_or_appear_as_reasons():
    v = score(CLAIMS, [ev("redirects", ("redirects_to_other_domain", "info"))])
    assert v.score == 0 and v.reasons == []


def test_unknown_signal_code_falls_back_to_severity_weight():
    assert weight_of("brand_new_unknown_code", "high") == 30
    assert weight_of("brand_new_unknown_code", "info") == 0


def test_verdict_carries_the_evidence_for_the_explainer():
    e = ev("message_rules", ("urgency", "low"))
    v = score(CLAIMS, [e])
    assert v.evidence == [e] and v.claims == CLAIMS


def test_prize_bait_with_a_link_is_worse_than_either_alone():
    bait = ev("message_rules", ("too_good_to_be_true", "medium"))
    alone = score(CLAIMS, [bait])
    with_link = score(LINKED, [bait])
    assert with_link.score > alone.score
    assert "bait_with_contact" in {r.code for r in with_link.reasons}
    assert with_link.verdict == "suspicious"


def test_bait_with_a_phone_or_email_also_counts():
    bait = ev("message_rules", ("too_good_to_be_true", "medium"))
    for kw in ({"phone_numbers": ["+1 415 555 0132"]}, {"emails": ["hr@x.example"]}):
        v = score(ExtractedClaims(transcript="x", **kw), [bait])
        assert "bait_with_contact" in {r.code for r in v.reasons}


def test_account_threat_with_a_link_combo():
    v = score(LINKED, [ev("message_rules", ("threat_or_arrest", "medium")), ev("redirects")])
    assert "threat_with_link" in {r.code for r in v.reasons}


def test_scam_verdict_keeps_confidence_even_if_links_were_unreachable():
    failed = [ev("redirects", ok=False, error="x"), ev("message_rules", ("pay_gift_card", "high"))]
    v = score(LINKED, failed)
    assert v.verdict == "scam" and v.confidence != "low"


def test_the_same_finding_on_two_links_is_listed_once():
    a = Evidence(tool="lookalike", target="a", signals=[Signal(code="sender_domain_mismatch", severity="high", message="claims X, link goes to a")])
    b = Evidence(tool="lookalike", target="b", signals=[Signal(code="sender_domain_mismatch", severity="high", message="claims X, link goes to b")])
    v = score(LINKED, [a, b])
    assert [r.code for r in v.reasons] == ["sender_domain_mismatch"]
