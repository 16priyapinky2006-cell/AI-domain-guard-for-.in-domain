"""Extra checks for the 'Check a domain' tab: signal table, closest brand, live DNS, domain age."""
import json
import socket
import urllib.request
from datetime import datetime, timezone
from difflib import SequenceMatcher

from features import BRANDS, KEYWORDS, clean, extract, main_label


def closest_brand(domain: str):
    host = clean(domain)
    name, _ = main_label(host)
    parts = name.split("-") + [name.replace("-", "")]
    sim, brand = max((SequenceMatcher(None, p, b).ratio(), b) for p in parts for b in BRANDS)
    return brand, sim


def signal_table(domain: str):
    """List of (label, value, is_warning)."""
    f, host = extract(domain), clean(domain)
    found = [k for k in KEYWORDS if k in host]
    brand, sim = closest_brand(domain)
    return [
        ("Urgency keywords", ", ".join(found) if found else "none", bool(found)),
        ("Closest known brand", f"{brand} ({sim:.0%} similar)", sim >= 0.75 and f["exact_brand"] == 0),
        ("Punycode (xn--)", "yes" if f["has_punycode"] else "no", bool(f["has_punycode"])),
        ("Digits in the name", str(f["digit_count"]), f["digit_count"] >= 3),
        ("Hyphens", str(f["hyphen_count"]), f["hyphen_count"] >= 2),
        ("Name length", f"{f['length']} characters", f["length"] >= 30),
        ("Random-looking letters (entropy)", f"{f['entropy']:.2f}", f["entropy"] >= 3.8),
    ]


def verdict(score: int):
    """(headline, colour). Never says 'safe': no signals is not a guarantee."""
    if score >= 80:
        return "High risk: matches common phishing patterns", "#FB7185"
    if score >= 50:
        return "Suspicious: worth a manual review", "#FBBF24"
    return "No strong warning signs found (this is not a guarantee of safety)", "#34D399"


def dns_check(domain: str):
    """IP addresses the domain resolves to ([] if it does not resolve)."""
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(clean(domain), None)})
    except OSError:
        return []


def domain_age_days(domain: str):
    """Days since registration via RDAP. None if unavailable (not every registry answers)."""
    try:
        req = urllib.request.Request(f"https://rdap.org/domain/{clean(domain)}",
                                     headers={"Accept": "application/rdap+json", "User-Agent": "domain-guard"})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read())
        for e in data.get("events", []):
            if e.get("eventAction") == "registration":
                d = datetime.fromisoformat(e["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(timezone.utc) - d).days
    except Exception:
        return None
    return None