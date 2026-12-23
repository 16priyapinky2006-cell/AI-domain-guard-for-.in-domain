
import re
import os
import time
import socket
import argparse
import pandas as pd
import requests
from genai_summary import analyze_nixi_evidence

from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
from urllib.parse import quote

try:
    import dns.resolver
except ImportError:
    dns = None


# =========================================================
# CONFIGURATION
# =========================================================

INPUT_FILE = "data/nixi_domains.csv"
OUTPUT_FILE = "data/nixi_analysis_results.csv"
INVALID_FILE = "data/nixi_invalid_records.csv"
DUPLICATE_FILE = "data/nixi_duplicates.csv"

# Change this after checking your CSV column names.
DOMAIN_COLUMN = None

MAX_WORKERS = 8
REQUEST_TIMEOUT = 8

# Optional: set VirusTotal API key as environment variable.
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()


# =========================================================
# DOMAIN VALIDATION
# =========================================================

def clean_domain(value):
    if pd.isna(value):
        return None

    value = str(value).strip().lower()

    if not value:
        return None

    value = value.replace("http://", "")
    value = value.replace("https://", "")
    value = value.split("/")[0]
    value = value.split("?")[0]
    value = value.split("#")[0]
    value = value.split(":")[0]
    value = value.rstrip(".")

    if value.startswith("www."):
        value = value[4:]

    try:
        value = value.encode("idna").decode("ascii")
    except Exception:
        return None

    if len(value) > 253:
        return None

    labels = value.split(".")

    if len(labels) < 2:
        return None

    for label in labels:
        if not label or len(label) > 63:
            return None

        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
            label
        ):
            return None

    return value


# =========================================================
# FIND DOMAIN COLUMN
# =========================================================

def identify_domain_column(df):

    if DOMAIN_COLUMN:
        if DOMAIN_COLUMN not in df.columns:
            raise ValueError(
                f"Column '{DOMAIN_COLUMN}' not found. "
                f"Available columns: {list(df.columns)}"
            )
        return DOMAIN_COLUMN

    candidates = [
        "domain",
        "domain name",
        "domain_name",
        "dns form",
        "dns_form",
        "fqdn",
        "hostname",
        "website"
    ]

    normalised = {
        str(col).strip().lower(): col
        for col in df.columns
    }

    for candidate in candidates:
        if candidate in normalised:
            return normalised[candidate]

    raise ValueError(
        "Domain column could not be identified.\n"
        f"Available columns: {list(df.columns)}\n"
        "Set DOMAIN_COLUMN to the correct column name."
    )


# =========================================================
# DNS CHECK
# =========================================================

def check_dns(domain):

    if dns is None:
        return "DNS_LIBRARY_NOT_INSTALLED", ""

    try:
        answers = dns.resolver.resolve(
            domain,
            "A",
            lifetime=REQUEST_TIMEOUT
        )

        ips = [str(answer) for answer in answers]

        return "RESOLVES", ", ".join(ips)

    except dns.resolver.NXDOMAIN:
        return "NXDOMAIN", ""

    except dns.resolver.NoAnswer:
        return "NO_A_RECORD", ""

    except dns.resolver.Timeout:
        return "TIMEOUT", ""

    except Exception as error:
        return "CHECK_ERROR", str(error)[:150]


# =========================================================
# RDAP CHECK
# =========================================================

def check_rdap(domain):

    url = (
        "https://rdap.org/domain/"
        + quote(domain, safe="")
    )

    try:
        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": "DomainGuard/1.0"}
        )

        if response.status_code == 404:
            return "NOT_FOUND", None, None

        if response.status_code == 429:
            return "RATE_LIMITED", None, None

        if response.status_code != 200:
            return (
                "HTTP_" + str(response.status_code),
                None,
                None
            )

        data = response.json()

        created = None

        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                created = event.get("eventDate")
                break

        age_days = None

        if created:
            created_time = pd.to_datetime(
                created,
                utc=True,
                errors="coerce"
            )

            if pd.notna(created_time):
                age_days = (
                    pd.Timestamp.now(tz="UTC") - created_time
                ).days

        return "AVAILABLE", created, age_days

    except requests.Timeout:
        return "TIMEOUT", None, None

    except Exception:
        return "CHECK_ERROR", None, None


# =========================================================
# VIRUSTOTAL CHECK (OPTIONAL)
# =========================================================

def check_virustotal(domain):

    if not VT_API_KEY:
        return "NOT_CHECKED", None, None

    url = (
        "https://www.virustotal.com/api/v3/domains/"
        + quote(domain, safe="")
    )

    headers = {
        "x-apikey": VT_API_KEY
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code == 404:
            return "NO_RECORD", 0, 0

        if response.status_code == 429:
            return "RATE_LIMITED", None, None

        if response.status_code != 200:
            return (
                "API_ERROR_" + str(response.status_code),
                None,
                None
            )

        data = response.json()

        stats = (
            data.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        return "CHECKED", malicious, suspicious

    except requests.Timeout:
        return "TIMEOUT", None, None

    except Exception:
        return "CHECK_ERROR", None, None


# =========================================================
# ANALYSE ONE DOMAIN
# =========================================================

def analyse_domain(domain):

    result = {
        "domain": domain,
        "dns_status": "NOT_CHECKED",
        "dns_ips": "",
        "rdap_status": "NOT_CHECKED",
        "registration_date": None,
        "domain_age_days": None,
        "vt_status": "NOT_CHECKED",
        "vt_malicious": None,
        "vt_suspicious": None,
        "final_verdict": "UNKNOWN",
        "evidence": ""
    }

    # DNS
    dns_status, dns_ips = check_dns(domain)

    result["dns_status"] = dns_status
    result["dns_ips"] = dns_ips

    # RDAP
    rdap_status, created, age = check_rdap(domain)

    result["rdap_status"] = rdap_status
    result["registration_date"] = created
    result["domain_age_days"] = age

    # VirusTotal
    vt_status, malicious, suspicious = check_virustotal(domain)

    result["vt_status"] = vt_status
    result["vt_malicious"] = malicious
    result["vt_suspicious"] = suspicious

    evidence = []

    if dns_status == "RESOLVES":
        evidence.append("DNS record found")

    elif dns_status == "NXDOMAIN":
        evidence.append("DNS NXDOMAIN response")

    if age is not None and age < 30:
        evidence.append("Domain registered less than 30 days ago")

    if vt_status == "CHECKED" and malicious and malicious > 0:
        result["final_verdict"] = "MALICIOUS"
        evidence.append(
            f"VirusTotal malicious detections: {malicious}"
        )

    elif (
        vt_status == "CHECKED"
        and malicious == 0
        and suspicious == 0
    ):
        result["final_verdict"] = "NO_KNOWN_THREAT"
        evidence.append(
            "No malicious or suspicious VirusTotal detections"
        )

    else:
        result["final_verdict"] = "UNKNOWN"
        evidence.append(
            "Insufficient threat intelligence evidence"
        )

    result["evidence"] = "; ".join(evidence)

    return result

    # Ollama GenAI evidence explanation
    ai_text, ai_used = analyze_nixi_evidence(
        domain=domain,
        dns_status=dns_status,
        rdap_status=rdap_status,
        age_days=age,
        vt_status=vt_status,
        vt_malicious=malicious,
        vt_suspicious=suspicious
    )

    result["ai_analysis"] = ai_text
    result["ai_used"] = ai_used

# =========================================================
# MAIN DATASET PROCESSING
# =========================================================

def main():

    print("\nDOMAIN GUARD - NIXI DATASET ANALYSIS")
    print("=" * 55)

    if not os.path.exists(INPUT_FILE):
        raise FileNotFoundError(
            f"Input file not found: {INPUT_FILE}"
        )

    if INPUT_FILE.lower().endswith((".xlsx", ".xls")):
        df = pd.read_excel(INPUT_FILE)
    else:
        df = pd.read_csv(INPUT_FILE)

    print("Original records:", len(df))
    print("Available columns:", list(df.columns))

    domain_col = identify_domain_column(df)

    print("Selected domain column:", domain_col)

    df["cleaned_domain"] = df[domain_col].apply(clean_domain)

    invalid = df[df["cleaned_domain"].isna()].copy()
    valid = df[df["cleaned_domain"].notna()].copy()

    print("Invalid records:", len(invalid))

    # Preserve duplicate rows separately.
    duplicates = valid[
        valid.duplicated(
            subset=["cleaned_domain"],
            keep="first"
        )
    ].copy()

    unique = valid.drop_duplicates(
        subset=["cleaned_domain"],
        keep="first"
    ).copy()

    print("Duplicate records:", len(duplicates))
    print("Unique domains to analyse:", len(unique))

    os.makedirs("data", exist_ok=True)

    invalid.to_csv(INVALID_FILE, index=False)
    duplicates.to_csv(DUPLICATE_FILE, index=False)

    domains = unique["cleaned_domain"].tolist()

    results = []

    print("\nStarting domain analysis...\n")

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:

        futures = {
            executor.submit(analyse_domain, domain): domain
            for domain in domains
        }

        for future in tqdm(
            as_completed(futures),
            total=len(futures),
            desc="Analysing domains"
        ):

            domain = futures[future]

            try:
                results.append(future.result())

            except Exception as error:
                results.append({
                    "domain": domain,
                    "final_verdict": "UNKNOWN",
                    "evidence": str(error)
                })

    results_df = pd.DataFrame(results)

    # Keep original NIXI columns in the final output.
    original_records = unique.drop(
        columns=["cleaned_domain"]
    ).copy()

    original_records["domain"] = domains

    final_df = original_records.merge(
        results_df,
        on="domain",
        how="left"
    )

    final_df.to_csv(OUTPUT_FILE, index=False)

    print("\n" + "=" * 55)
    print("ANALYSIS COMPLETED")
    print("=" * 55)

    print("Original records:", len(df))
    print("Invalid records:", len(invalid))
    print("Duplicate records:", len(duplicates))
    print("Unique domains analysed:", len(results_df))

    print("\nFinal verdict summary:")

    print(
        results_df["final_verdict"]
        .value_counts(dropna=False)
    )

    print("\nOutput files:")
    print(OUTPUT_FILE)
    print(INVALID_FILE)
    print(DUPLICATE_FILE)

    if not VT_API_KEY:
        print(
            "\nNOTE: VirusTotal API key not configured. "
            "Threat intelligence was not checked."
        )

    print(
        "\nIMPORTANT: UNKNOWN and NO_KNOWN_THREAT "
        "are not proof that a domain is legitimate."
    )


if __name__ == "__main__":
    main()
