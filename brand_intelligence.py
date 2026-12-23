
"""Brand impersonation and typosquatting analysis."""

import re
from difflib import SequenceMatcher

from features import BRANDS, KEYWORDS, clean, main_label


# Known official domain patterns used to reduce obvious false positives.
# This is a small reference list, not a complete verification database.
OFFICIAL_DOMAINS = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axisbank": ["axisbank.com"],
    "pnb": ["pnbindia.in"],
    "irctc": ["irctc.co.in"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "gpay": ["pay.google.com"],
    "amazon": ["amazon.in", "amazon.com"],
    "flipkart": ["flipkart.com"],
    "uidai": ["uidai.gov.in"],
    "aadhaar": ["uidai.gov.in"],
    "epfo": ["epfindia.gov.in"],
    "digilocker": ["digilocker.gov.in"],
    "incometax": ["incometax.gov.in"],
}

SUSPICIOUS_KEYWORDS = [
    "login", "kyc", "refund", "verify", "secure",
    "update", "account", "support", "helpdesk",
    "reward", "claim", "otp", "payment", "signin"
]


def normalize_domain(domain):
    """Normalize a domain before analysis."""
    value = clean(str(domain))
    value = value.strip().lower()
    return value.rstrip(".")


def is_known_official_domain(domain, brand):
    """Check exact match or subdomain of a listed official domain."""
    official_domains = OFFICIAL_DOMAINS.get(brand, [])

    for official in official_domains:
        if domain == official or domain.endswith("." + official):
            return True

    return False


def analyze_brand(domain):
    """
    Analyze a domain for possible brand impersonation.

    Returns indicators for investigation. It does not confirm
    that a domain is malicious.
    """

    domain = normalize_domain(domain)

    if not domain or "." not in domain:
        raise ValueError("Enter a valid domain.")

    label, subdomains = main_label(domain)

    normalized_label = re.sub(r"[^a-z0-9]", "", label.lower())

    if not normalized_label:
        return {
            "domain": domain,
            "matched_brand": None,
            "similarity": 0,
            "classification": "No brand match",
            "keywords": [],
            "signals": [],
            "is_suspicious": False,
            "official_domain_match": False,
        }

    matches = []

    for brand in BRANDS:
        brand_clean = re.sub(r"[^a-z0-9]", "", brand.lower())

        similarity = SequenceMatcher(
            None,
            normalized_label,
            brand_clean
        ).ratio()

        if brand_clean in normalized_label:
            similarity = max(similarity, 0.90)

        matches.append((brand, similarity))

    matched_brand, similarity = max(
        matches,
        key=lambda item: item[1]
    )

    similarity_percent = round(similarity * 100, 2)

    official_match = is_known_official_domain(
        domain,
        matched_brand
    )

    keyword_matches = [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in domain
    ]

    signals = []

    if similarity >= 0.72:
        signals.append(
            f"Domain name resembles the brand '{matched_brand}'."
        )

    if normalized_label != matched_brand and similarity >= 0.72:
        signals.append(
            "Possible spelling manipulation or typosquatting."
        )

    if keyword_matches:
        signals.append(
            "Suspicious keywords detected: "
            + ", ".join(keyword_matches)
        )

    if subdomains > 1:
        signals.append(
            "Multiple subdomain levels detected."
        )

    if official_match:
        classification = "Known reference domain match"
        suspicious = False

    elif similarity >= 0.85:
        classification = "Strong brand similarity"
        suspicious = True

    elif similarity >= 0.72:
        classification = "Possible brand impersonation"
        suspicious = True

    elif keyword_matches:
        classification = "Suspicious keyword pattern"
        suspicious = True

    else:
        classification = "No strong brand impersonation signal"
        suspicious = False

    return {
        "domain": domain,
        "matched_brand": matched_brand,
        "similarity": similarity_percent,
        "classification": classification,
        "keywords": keyword_matches,
        "signals": signals,
        "is_suspicious": suspicious,
        "official_domain_match": official_match,
    }
