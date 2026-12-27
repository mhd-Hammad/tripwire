"""Brands that scammers imitate most, with the domains each one really uses.

Not exhaustive. Brands are matched by a lowercase token (no spaces). Aliases map
what a message might say ("Google Play", "Meta") to a token.
"""

BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "amazon.ca", "amazon.com.au", "amazonaws.com", "aws.com", "primevideo.com", "audible.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "windows.com", "xbox.com", "skype.com", "msn.com", "bing.com"},
    "apple": {"apple.com", "icloud.com", "me.com", "itunes.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "goo.gl", "googleapis.com", "gstatic.com", "google.co.uk", "google.co.in", "google.de"},
    "facebook": {"facebook.com", "fb.com", "fb.me", "meta.com", "messenger.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "netflix": {"netflix.com", "nflxext.com"},
    "spotify": {"spotify.com"},
    "linkedin": {"linkedin.com", "lnkd.in"},
    "twitter": {"twitter.com", "x.com", "t.co"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "ebay": {"ebay.com", "ebay.co.uk", "ebay.de"},
    "walmart": {"walmart.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com", "binance.us"},
    "metamask": {"metamask.io"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "chase": {"chase.com", "jpmorganchase.com", "jpmorgan.com"},
    "wellsfargo": {"wellsfargo.com", "wf.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "citibank": {"citi.com", "citibank.com"},
    "capitalone": {"capitalone.com"},
    "americanexpress": {"americanexpress.com", "amex.com"},
    "usaa": {"usaa.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk"},
    "barclays": {"barclays.co.uk", "barclays.com"},
    "revolut": {"revolut.com"},
    "venmo": {"venmo.com"},
    "cashapp": {"cash.app", "cashapp.com", "square.com"},
    "zelle": {"zellepay.com"},
    "usps": {"usps.com"},
    "ups": {"ups.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "irs": {"irs.gov"},
    "att": {"att.com"},
    "verizon": {"verizon.com", "verizonwireless.com"},
    "tmobile": {"t-mobile.com", "tmobile.com"},
}

ALIASES: dict[str, str] = {
    "googleplay": "google", "gmail": "google", "youtube": "google", "meta": "facebook",
    "outlook": "microsoft", "office365": "microsoft", "windows": "microsoft", "xbox": "microsoft",
    "icloud": "apple", "applepay": "apple", "itunes": "apple", "amazonprime": "amazon", "prime": "amazon",
    "bofa": "bankofamerica", "bankamerica": "bankofamerica", "citi": "citibank", "amex": "americanexpress",
    "jpmorgan": "chase", "chasebank": "chase", "wells": "wellsfargo", "t-mobile": "tmobile",
    "unitedstatespostalservice": "usps", "postalservice": "usps", "internalrevenueservice": "irs",
    "x": "twitter",
}

# Words scammers glue onto a brand name.
KEYWORDS = (
    "secure|security|login|signin|logon|verify|verification|support|help|helpdesk|account|accounts|service|services|"
    "update|alert|alerts|billing|payment|payments|pay|online|official|my|app|mobile|wallet|refund|team|customer|care|"
    "center|centre|portal|web|auth|id|safe|resolve|resolution|unlock|recover|recovery|confirm|claim|rewards|bonus"
)

# TLDs where an exact brand label is treated as the real brand (e.g. amazon.de).
TRUSTED_TLDS = {
    "com", "net", "org", "co.uk", "uk", "de", "fr", "it", "es", "nl", "ca", "com.au", "au", "in", "co.in", "jp",
    "co.jp", "br", "com.br", "mx", "com.mx", "ie", "se", "ch", "at", "be", "pl", "us", "gov", "edu", "io", "me",
}

# Cheap or free TLDs that are heavily used for throwaway scam sites.
RISKY_TLDS = {
    "top", "xyz", "click", "support", "live", "online", "site", "shop", "store", "club", "icu", "buzz", "vip",
    "work", "rest", "fit", "cfd", "sbs", "monster", "tk", "ml", "ga", "cf", "gq", "link", "info", "bid", "loan",
}

# Ordinary words that sit one edit away from a brand (stream/steam, apply/apple). A typo match
# on these is far more likely a normal site than an imitation.
COMMON_WORDS = {
    "stream", "steal", "steak", "steams", "apply", "ample", "applet", "apples", "chases", "chaser", "chased", "googled",
}

_DISPLAY = {
    "paypal": "PayPal", "ebay": "eBay", "linkedin": "LinkedIn", "whatsapp": "WhatsApp", "youtube": "YouTube",
    "wellsfargo": "Wells Fargo", "bankofamerica": "Bank of America", "americanexpress": "American Express",
    "tmobile": "T-Mobile", "usps": "USPS", "ups": "UPS", "irs": "the IRS", "att": "AT&T", "dhl": "DHL", "hsbc": "HSBC",
    "usaa": "USAA", "docusign": "DocuSign", "metamask": "MetaMask", "cashapp": "Cash App", "capitalone": "Capital One",
    "citibank": "Citibank", "fedex": "FedEx", "dropbox": "Dropbox", "coinbase": "Coinbase",
}


def display_name(brand: str) -> str:
    return _DISPLAY.get(brand, brand.capitalize())
