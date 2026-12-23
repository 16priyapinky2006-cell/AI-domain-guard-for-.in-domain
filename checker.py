
"""Additional domain checks for Domain Guard."""

import json
import socket
import urllib.request

from datetime import datetime, timezone
from difflib import SequenceMatcher

from features import (
    BRANDS,
    KEYWORDS,
    clean,
    extract,
    main_label
)


# =====================================================
# 1. CLOSEST BRAND
# =====================================================

def closest_brand(domain: str):

    host = clean(domain)

    name, _ = main_label(host)

    parts = name.split("-") + [name.replace("-", "")]

    sim, brand = max(
        (
            SequenceMatcher(None, part, b).ratio(),
            b
        )
        for part in parts
        for b in BRANDS
    )

    return brand, sim


# =====================================================
# 2. SIGNAL TABLE
# =====================================================

def signal_table(domain: str):

    f = extract(domain)

    host = clean(domain)

    found = [
        keyword
        for keyword in KEYWORDS
        if keyword in host
    ]

    brand, sim = closest_brand(domain)

    return [

        (
            "Urgency keywords",
            ", ".join(found) if found else "None",
            bool(found)
        ),

        (
            "Closest known brand",
            f"{brand} ({sim:.0%} similar)",
            sim >= 0.85 and f["exact_brand"] == 0
        ),

        (
            "Punycode (xn--)",
            "Yes" if f["has_punycode"] else "No",
            bool(f["has_punycode"])
        ),

        (
            "Digits in the name",
            str(f["digit_count"]),
            f["digit_count"] >= 3
        ),

        # Hyphen count is informational only.
        (
            "Hyphens",
            str(f["hyphen_count"]),
            False
        ),

        (
            "Name length",
            f"{f['length']} characters",
            f["length"] >= 40
        ),

        (
            "Random-looking letters (entropy)",
            f"{f['entropy']:.2f}",
            f["entropy"] >= 4.2
        )
    ]


# =====================================================
# 3. RISK VERDICT
# =====================================================

def verdict(score: int):

    if score >= 80:
        return (
            "High ML risk: requires independent verification",
            "#FB7185"
        )

    if score >= 50:
        return (
            "Suspicious ML pattern: manual review required",
            "#FBBF24"
        )

    return (
        "Low ML risk: no strong warning signs found",
        "#34D399"
    )


# =====================================================
# 4. LIVE DNS CHECK
# =====================================================

def dns_check(domain: str):

    try:

        host = clean(domain)

        results = socket.getaddrinfo(
            host,
            None
        )

        return sorted({
            result[4][0]
            for result in results
        })

    except (OSError, ValueError):
        return []


# =====================================================
# 5. DOMAIN AGE USING RDAP
# =====================================================

def domain_age_days(domain: str):

    try:

        host = clean(domain)

        url = f"https://rdap.org/domain/{host}"

        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/rdap+json",
                "User-Agent": "DomainGuard/1.0"
            }
        )

        with urllib.request.urlopen(
            request,
            timeout=10
        ) as response:

            data = json.loads(
                response.read()
            )

        for event in data.get("events", []):

            if event.get("eventAction") == "registration":

                registration_date = datetime.fromisoformat(
                    event["eventDate"].replace("Z", "+00:00")
                )

                return (
                    datetime.now(timezone.utc)
                    - registration_date
                ).days

    except Exception:
        return None

    return None


# =====================================================
# 6. DOMAIN AGE STATUS
# =====================================================

def domain_age_status(age):

    if age is None:
        return "Registration age unavailable"

    if age < 30:
        return "Recently registered - investigate further"

    if age < 180:
        return "Relatively new domain"

    return "Established registration age"
