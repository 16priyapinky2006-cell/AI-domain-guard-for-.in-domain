"""Score a domain: risk 0-100, tier, and human-readable reasons."""
from difflib import SequenceMatcher

import joblib
import pandas as pd

from features import BRANDS, FEATURES, KEYWORDS, clean, extract, free_host, main_label

_art = joblib.load("models/model.joblib")
MODEL, BASE = _art["model"], _art["baseline"]

GENERIC = {
    "digit_count": "Digits in the name ({digit_count})",
    "digit_ratio": "High share of digits ({digit_ratio:.0%})",
    "length": "Long name ({length} characters)",
    "entropy": "Random-looking letters (entropy {entropy:.1f})",
    "hyphen_count": "Many hyphens ({hyphen_count})",
    "subdomain_count": "Extra subdomain levels ({subdomain_count})",
}


def tier(score: int) -> str:
    return "High" if score >= 80 else "Medium" if score >= 50 else "Low"


def facts(domain: str) -> list:
    """Specific, checkable signals (so the analyst sees WHAT matched)."""
    host = clean(domain)
    name, _ = main_label(host)
    out = []
    found = [k for k in KEYWORDS if k in host]
    if found:
        out.append("Uses urgency keyword(s): " + ", ".join(found))
    parts = name.split("-") + [name.replace("-", "")]
    sim, brand = max((SequenceMatcher(None, p, b).ratio(), b) for p in parts for b in BRANDS)
    if name != brand and sim >= 0.75:
        out.append(f"Looks like the brand '{brand}' (lookalike)")
    if "xn--" in host:
        out.append("Uses punycode (possible lookalike characters)")
    fh = free_host(host)
    if fh:
        out.append(f"Free hosting platform ({fh}): often abused, but also used by normal sites")
    return out


def score_domain(domain: str) -> dict:
    row = pd.DataFrame([extract(domain)])[FEATURES]
    p = MODEL.predict_proba(row)[0, 1]
    # Occlusion: reset one feature to the "normal" value and see how far the score drops.
    drops = {}
    for f in FEATURES:
        r2 = row.copy()
        r2[f] = BASE[f]
        drops[f] = p - MODEL.predict_proba(r2)[0, 1]
    reasons = facts(domain)
    fv = extract(domain)
    for f, d in sorted(drops.items(), key=lambda t: -t[1]):
        if len(reasons) >= 3:
            break
        if f in GENERIC and d > 0.05:
            reasons.append(GENERIC[f].format(**fv))
    s = int(round(p * 100))
    return {"domain": domain, "score": s, "tier": tier(s),
            "reasons": "; ".join(reasons[:3]) if reasons else "No strong warning signs"}