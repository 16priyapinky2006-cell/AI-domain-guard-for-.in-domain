
"""Turn a domain name into numbers the model can learn from."""

import math
import re
from collections import Counter
from difflib import SequenceMatcher


BRANDS = [
    "sbi", "hdfc", "icici", "axisbank", "pnb", "irctc",
    "paytm", "phonepe", "gpay", "incometax", "uidai",
    "aadhaar", "epfo", "digilocker", "flipkart", "amazon"
]

KEYWORDS = [
    "login", "kyc", "refund", "verify", "secure", "update",
    "gov", "bank", "account", "support", "helpdesk",
    "reward", "claim", "pay", "otp"
]

SECOND_LEVEL = {
    "co", "org", "net", "ac", "gov", "nic",
    "edu", "res", "ernet"
}

FREE_HOSTS = (
    "pages.dev", "workers.dev", "github.io", "gitlab.io",
    "vercel.app", "netlify.app", "herokuapp.com",
    "blogspot.com", "weebly.com", "wixsite.com",
    "framer.app", "bolt.host", "beget.app", "web.app",
    "firebaseapp.com", "onrender.com", "glitch.me",
    "repl.co", "webflow.io", "wordpress.com",
    "square.site", "gitbook.io", "azurewebsites.net",
    "ngrok-free.app", "r2.dev", "surge.sh"
)


# Hyphen count is intentionally excluded from model features.
# It is still extracted for display in the dashboard.

FEATURES = [
    "length",
    "digit_count",
    "digit_ratio",
    "subdomain_count",
    "entropy",
    "keyword_hits",
    "contains_brand",
    "brand_similarity",
    "exact_brand",
    "has_punycode"
]


def clean(domain: str) -> str:
    d = str(domain).strip().lower()

    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split(":")[0]

    if d.startswith("www."):
        d = d[4:]

    return d


def free_host(host: str):
    for h in FREE_HOSTS:
        if host == h or host.endswith("." + h):
            return h

    return None


def main_label(host: str):
    fh = free_host(host)

    if fh and host != fh:
        parts = host[:-len(fh) - 1].split(".")
        return parts[-1], len(parts) - 1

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

    return -sum(
        (v / len(s)) * math.log2(v / len(s))
        for v in c.values()
    )


def extract(domain: str) -> dict:
    host = clean(domain)

    name, subs = main_label(host)
    fh = free_host(host)

    body = host[:-len(fh) - 1] if fh and host != fh else host

    tokens = name.split("-")

    digits = sum(ch.isdigit() for ch in body)

    contains = any(
        (b in tokens)
        or (len(b) >= 4 and b in name)
        or name.startswith(b)
        for b in BRANDS
    )

    sim = max(
        SequenceMatcher(
            None,
            name.replace("-", ""),
            b
        ).ratio()
        for b in BRANDS
    )

    return {
        "length": len(body),
        "digit_count": digits,
        "digit_ratio": digits / max(len(body), 1),

        # Kept for dashboard display, not used for ML.
        "hyphen_count": body.count("-"),

        "subdomain_count": subs,
        "entropy": entropy(name),
        "keyword_hits": sum(k in body for k in KEYWORDS),
        "contains_brand": int(contains),
        "brand_similarity": sim,
        "exact_brand": int(name in BRANDS),
        "has_punycode": int("xn--" in host)
    }
