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
# Free hosting / site-builder platforms. Anyone can create a page here, so the part BEFORE
# the platform name is the "real" name, and the platform itself says nothing about the owner.
FREE_HOSTS = ("pages.dev", "workers.dev", "github.io", "gitlab.io", "vercel.app", "netlify.app",
              "herokuapp.com", "blogspot.com", "weebly.com", "wixsite.com", "framer.app",
              "bolt.host", "beget.app", "web.app", "firebaseapp.com", "onrender.com",
              "glitch.me", "repl.co", "webflow.io", "wordpress.com", "square.site",
              "gitbook.io", "azurewebsites.net", "ngrok-free.app", "r2.dev", "surge.sh")

FEATURES = ["length", "digit_count", "digit_ratio", "hyphen_count", "subdomain_count",
            "entropy", "keyword_hits", "contains_brand", "brand_similarity",
            "exact_brand", "has_punycode"]


def clean(domain: str) -> str:
    d = domain.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split(":")[0]
    return d[4:] if d.startswith("www.") else d


def free_host(host: str):
    """The free-hosting platform this host sits on (e.g. 'pages.dev'), or None."""
    for h in FREE_HOSTS:
        if host == h or host.endswith("." + h):
            return h
    return None


def main_label(host: str):
    """Return (name part, number of subdomains). sbi-kyc.co.in -> 'sbi-kyc'."""
    fh = free_host(host)
    if fh and host != fh:                       # my-site.pages.dev -> name 'my-site', 0 subdomains
        parts = host[: -len(fh) - 1].split(".")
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
    return -sum((v / len(s)) * math.log2(v / len(s)) for v in c.values())


def extract(domain: str) -> dict:
    host = clean(domain)
    name, subs = main_label(host)
    fh = free_host(host)
    body = host[: -len(fh) - 1] if fh and host != fh else host   # host without the platform part
    tokens = name.split("-")
    digits = sum(ch.isdigit() for ch in body)
    contains = any(
        (b in tokens) or (len(b) >= 4 and b in name) or name.startswith(b) for b in BRANDS)
    sim = max(SequenceMatcher(None, name.replace("-", ""), b).ratio() for b in BRANDS)
    return {
        "length": len(body),
        "digit_count": digits,
        "digit_ratio": digits / max(len(body), 1),
        "hyphen_count": body.count("-"),
        "subdomain_count": subs,
        "entropy": entropy(name),
        "keyword_hits": sum(k in body for k in KEYWORDS),
        "contains_brand": int(contains),
        "brand_similarity": sim,
        "exact_brand": int(name in BRANDS),
        "has_punycode": int("xn--" in host),
    }