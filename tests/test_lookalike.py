import pytest

from app.pipeline.lookalike import _edit_distance, _skeletons, check_lookalike, is_official, resolve_brand


def codes(url, claimed=()):
    return {s.code for s in check_lookalike(url, claimed).signals}


@pytest.mark.parametrize(
    "host",
    [
        "paypal.com", "www.paypal.com", "paypal.me", "amazon.de", "amazon.co.uk", "aws.amazon.com", "mail.google.com",
        "support.apple.com", "login.microsoftonline.com", "accounts.google.com", "wellsfargo.com", "chase.com",
        "pineapple.com", "appleseed.com", "grapple.com", "stream.com", "apply.com", "ample.com", "chases.com", "example.com", "bit.ly", "github.com", "forgehacks.dev",
    ],
)
def test_legitimate_hosts_raise_no_brand_signals(host):
    assert not (codes(host) - {"risky_tld"}), codes(host)


@pytest.mark.parametrize(
    "host,expected",
    [
        ("paypa1.com", "lookalike_spelling"),
        ("paypa1-secure.top", "lookalike_spelling"),
        ("rnicrosoft.com", "lookalike_spelling"),
        ("micros0ft-support.top", "lookalike_spelling"),
        ("g00gle.com", "lookalike_spelling"),
        ("amaz0n.com", "lookalike_spelling"),
        ("paypall.com", "typosquat"),
        ("amazom.com", "typosquat"),
        ("netflixx.com", "typosquat"),
        ("paypal.com.secure-login.top", "brand_in_subdomain"),
        ("www.amazon.com.account-verify.info", "brand_in_subdomain"),
        ("secure-paypal.xyz", "brand_in_domain"),
        ("chase-secure-login.top", "brand_in_domain"),
        ("usps-redelivery.info", "brand_in_domain"),
        ("applesupport.com", "brand_in_domain"),
        ("paypal.xyz", "brand_in_domain"),
        ("amazon.top", "brand_in_domain"),
    ],
)
def test_imitations_are_flagged(host, expected):
    assert expected in codes(host)


def test_cyrillic_a_in_apple_is_flagged_as_mixed_script():
    assert {"mixed_scripts", "lookalike_spelling"} <= codes("аpple.com")  # first letter is Cyrillic


def test_punycode_form_is_decoded_before_checking():
    assert "mixed_scripts" in codes("xn--pple-43d.com")  # same name in punycode


def test_all_cyrillic_lookalike_is_flagged():
    assert "lookalike_letters" in codes("аррӏе.com")  # entirely Cyrillic letters that read as "apple"


def test_claimed_brand_must_match_link_domain():
    sigs = check_lookalike("https://totally-unrelated.top/pay", ["PayPal"]).signals
    assert "sender_domain_mismatch" in {s.code for s in sigs}


def test_claimed_brand_matching_link_is_fine():
    ev = check_lookalike("https://www.paypal.com/signin", ["PayPal"])
    assert "sender_domain_mismatch" not in {s.code for s in ev.signals}
    assert ev.data["claimed_match"] == ["paypal"]


def test_unknown_claimed_brand_is_ignored():
    assert "sender_domain_mismatch" not in codes("https://random-shop.top", ["Bob's Pizza"])


def test_imitating_the_claimed_brand_raises_both_signals():
    # "this message is from PayPal" + "the link imitates PayPal" are two separate true facts
    assert {"lookalike_spelling", "sender_domain_mismatch"} <= codes("https://paypa1.com", ["PayPal"])


@pytest.mark.parametrize("name,brand", [("Google Play", "google"), ("PayPal Inc.", "paypal"), ("Chase Bank", "chase"),
                                         ("Wells Fargo", "wellsfargo"), ("Meta", "facebook"), ("USPS", "usps"),
                                         ("Bank of America", "bankofamerica"), ("Amex", "americanexpress")])
def test_brand_names_in_messages_resolve(name, brand):
    assert resolve_brand(name) == brand


def test_unknown_brand_does_not_resolve():
    assert resolve_brand("Local Bakery") is None


def test_risky_tld_and_structure_signals():
    assert "risky_tld" in codes("shop-now.top")
    assert "deep_subdomains" in codes("a.b.c.d.e.example.com")
    assert "hyphen_heavy" in codes("get-free-gift-card-now.com")


@pytest.mark.parametrize("target", ["93.184.216.34", "", "https://[::1]/"])
def test_ip_and_empty_are_not_domains(target):
    ev = check_lookalike(target)
    assert ev.ok is False and ev.signals == []


def test_helpers():
    assert _edit_distance("paypal", "paypall") == 1
    assert _edit_distance("paypal", "paypla") == 1  # swap
    assert _edit_distance("abc", "xyz") == 3
    assert "paypal" in _skeletons("paypa1")
    assert "microsoft" in _skeletons("rnicrosoft")
    assert is_official("accounts.google.com", "google") and not is_official("google.top", "google")


def test_typo_is_medium_not_high_because_real_words_collide_with_brands():
    sev = {s.code: s.severity for s in check_lookalike("amazom.com").signals}
    assert sev["typosquat"] == "medium"
    assert {s.code: s.severity for s in check_lookalike("paypa1.com").signals}["lookalike_spelling"] == "high"


def test_messages_use_readable_brand_names():
    msgs = " ".join(s.message for s in check_lookalike("https://wellsfargo-secure-login.top", ["Wells Fargo"]).signals)
    assert "Wells Fargo" in msgs and "wellsfargo" not in msgs.replace("wellsfargo-secure-login", "")
