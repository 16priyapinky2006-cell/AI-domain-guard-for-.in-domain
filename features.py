"""Turn a domain name into numbers (features) the model can learn from."""
import math
import re
from collections import Counter
from difflib import SequenceMatcher

BRANDS = ["sbi", "hdfc", "icici", "axisbank", "pnb", "irctc", "paytm", "phonepe",
          "gpay", "incometax", "uidai", "aadhaar", "epfo", "digilocker",
          "flipkart", "amazon"]
KEYWORDS = ["login", "kyc", "refund", "verify", "secure", "update", "gov", "bank",
            "account", "support", "helpdesk", "reward", "claim", "pay", "otp"]
SECOND_LEVEL = {"co", "org", "net", "ac", "gov", "nic", "edu", "res", "ernet"}

FEATURES = ["length", "digit_count", "digit_ratio", "hyphen_count", "subdomain_count",
            "entropy", "keyword_hits", "contains_brand", "brand_similarity",
            "exact_brand", "has_punycode"]


def clean(domain: str) -> str:
    d = domain.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split(":")[0]
    return d[4:] if d.startswith("www.") else d


def main_label(host: str):
    """Return (name part, number of subdomains). sbi-kyc.co.in -> 'sbi-kyc'."""
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in SECOND_LEVEL:
        return parts[-3], len(parts) - 3
    if len(parts) >= 2:
        return parts[-2], len(parts) - 2
    return parts[0], 0


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum((v / len(s)) * math.log2(v / len(s)) for v in c.values())


def extract(domain: str) -> dict:
    host = clean(domain)
    name, subs = main_label(host)
    tokens = name.split("-")
    digits = sum(ch.isdigit() for ch in host)
    contains = any(
        (b in tokens) or (len(b) >= 4 and b in name) or name.startswith(b) for b in BRANDS)
    sim = max(SequenceMatcher(None, name.replace("-", ""), b).ratio() for b in BRANDS)
    return {
        "length": len(host),
        "digit_count": digits,
        "digit_ratio": digits / max(len(host), 1),
        "hyphen_count": host.count("-"),
        "subdomain_count": subs,
        "entropy": entropy(name),
        "keyword_hits": sum(k in host for k in KEYWORDS),
        "contains_brand": int(contains),
        "brand_similarity": sim,
        "exact_brand": int(name in BRANDS),
        "has_punycode": int("xn--" in host),
    }