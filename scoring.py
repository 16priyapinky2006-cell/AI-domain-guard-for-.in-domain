
"""Evidence-based domain risk scoring.
Weak indicators alone must never produce a high-risk verdict.
"""

from difflib import SequenceMatcher

from features import (
    BRANDS,
    KEYWORDS,
    clean,
    main_label,
    free_host,
)


def tier(score: int) -> str:
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def analyze_signals(domain: str) -> dict:
    host = clean(domain)
    name, subdomains = main_label(host)
    label = name.lower()
    compact = label.replace("-", "")
    tokens = set(label.split("-"))

    score = 0
    reasons = []
    strong_signals = []

    # 1. Brand impersonation: exact brand combined with
    # suspicious words in the same domain label.
    matched_brands = [b for b in BRANDS if b in tokens]

    matched_keywords = [
        k for k in KEYWORDS
        if k in label
    ]

    if matched_brands and matched_keywords:
        score += 45
        strong_signals.append("brand_keyword")
        reasons.append(
            "Brand name combined with suspicious keyword(s): "
            + ", ".join(matched_brands + matched_keywords)
        )

    # 2. Possible typosquatting.
    # Exact brand names are NOT treated as typosquatting.
    typo_matches = []

    for brand in BRANDS:
        if len(brand) < 4 or compact == brand:
            continue

        similarity = SequenceMatcher(
            None, compact, brand
        ).ratio()

        # Similar length reduces unrelated matches.
        if similarity >= 0.88 and abs(len(compact) - len(brand)) <= 2:
            typo_matches.append((similarity, brand))

    if typo_matches:
        similarity, brand = max(typo_matches)

        score += 40
        strong_signals.append("possible_typosquatting")
        reasons.append(
            f"Domain name closely resembles brand '{brand}' "
            f"(similarity {similarity:.2f})"
        )

    # 3. Punycode is a warning, not proof.
    if "xn--" in host:
        score += 15
        reasons.append("Punycode detected; inspect for lookalike characters")

    # 4. Keywords are weak supporting evidence.
    # Do not add them again if already counted with a brand.
    if matched_keywords and not matched_brands:
        score += min(5 * len(matched_keywords), 15)
        reasons.append(
            "Suspicious keyword(s): " + ", ".join(matched_keywords)
        )

    # 5. Free hosting is only a weak supporting indicator.
    hosting = free_host(host)
    if hosting:
        score += 5
        reasons.append(f"Hosted on free platform: {hosting}")

    # Long names, entropy, digits and subdomains are NOT
    # independently used to increase the risk score.

    score = min(score, 100)

    # High risk requires stronger evidence.
    high_risk_evidence = (
        "brand_keyword" in strong_signals
        or (
            "possible_typosquatting" in strong_signals
            and bool(matched_keywords)
        )
    )

    if score >= 60 and not high_risk_evidence:
        score = 59

    return {
        "domain": domain,
        "score": score,
        "tier": tier(score),
        "reasons": (
            "; ".join(reasons)
            if reasons
            else "No strong suspicious indicators found"
        ),
        "verdict": (
            "Needs investigation"
            if high_risk_evidence
            else "No strong indicators found"
        )
    }


def score_domain(domain: str) -> dict:
    return analyze_signals(domain)
