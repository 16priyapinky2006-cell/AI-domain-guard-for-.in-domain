
import os
import re
import sqlite3
from datetime import datetime

import pandas as pd
import streamlit as st

from scoring import score_domain
from checker import dns_check, domain_age_days, signal_table
from brand_intelligence import analyze_brand


# =========================================================
# 1. CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="Domain Guard | Security Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(BASE_DIR, "data", "scored.csv")
DB_PATH = os.path.join(BASE_DIR, "feedback.db")

os.makedirs(os.path.join(BASE_DIR, "data"), exist_ok=True)

LOW_LIMIT = 30
HIGH_LIMIT = 60


# =========================================================
# 2. DATABASE
# =========================================================

def get_connection():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def table_columns(conn, table_name):
    return {
        row["name"]
        for row in conn.execute(
            f"PRAGMA table_info({table_name})"
        ).fetchall()
    }


def migrate_feedback(conn):
    exists = conn.execute("""
        SELECT name FROM sqlite_master
        WHERE type='table' AND name='feedback'
    """).fetchone()

    if not exists:
        conn.execute("""
            CREATE TABLE feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT,
                feedback TEXT,
                comments TEXT,
                submitted_at TEXT
            )
        """)
        return

    columns = table_columns(conn, "feedback")

    required = {
        "domain": "TEXT",
        "feedback": "TEXT",
        "comments": "TEXT",
        "submitted_at": "TEXT"
    }

    for column, dtype in required.items():
        if column not in columns:
            conn.execute(
                f"ALTER TABLE feedback ADD COLUMN {column} {dtype}"
            )

    columns = table_columns(conn, "feedback")

    legacy_mappings = {
        "analyst_feedback": "feedback",
        "feedback_type": "feedback",
        "rating": "feedback",
        "created_at": "submitted_at",
        "timestamp": "submitted_at",
        "domain_name": "domain"
    }

    for old_column, new_column in legacy_mappings.items():
        if old_column in columns:
            conn.execute(f"""
                UPDATE feedback
                SET {new_column} = CAST({old_column} AS TEXT)
                WHERE {new_column} IS NULL OR {new_column} = ''
            """)


def migrate_support_requests(conn):
    exists = conn.execute("""
        SELECT name FROM sqlite_master
        WHERE type='table' AND name='support_requests'
    """).fetchone()

    if not exists:
        conn.execute("""
            CREATE TABLE support_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                email TEXT,
                subject TEXT,
                message TEXT,
                submitted_at TEXT
            )
        """)
        return

    columns = table_columns(conn, "support_requests")

    required = {
        "id", "name", "email",
        "subject", "message", "submitted_at"
    }

    if required.issubset(columns):
        return

    old_rows = conn.execute(
        "SELECT * FROM support_requests"
    ).fetchall()

    conn.execute("DROP TABLE IF EXISTS support_requests_new")

    conn.execute("""
        CREATE TABLE support_requests_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            email TEXT,
            subject TEXT,
            message TEXT,
            submitted_at TEXT
        )
    """)

    for row in old_rows:
        data = dict(row)

        name = (
            data.get("name")
            or data.get("full_name")
            or data.get("username")
            or ""
        )

        email = data.get("email") or ""

        subject = (
            data.get("subject")
            or data.get("category")
            or data.get("title")
            or "General Enquiry"
        )

        message = (
            data.get("message")
            or data.get("description")
            or data.get("details")
            or data.get("comments")
            or ""
        )

        submitted_at = (
            data.get("submitted_at")
            or data.get("created_at")
            or data.get("timestamp")
            or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )

        conn.execute("""
            INSERT INTO support_requests_new
            (name, email, subject, message, submitted_at)
            VALUES (?, ?, ?, ?, ?)
        """, (name, email, subject, message, submitted_at))

    conn.execute("DROP TABLE support_requests")

    conn.execute("""
        ALTER TABLE support_requests_new
        RENAME TO support_requests
    """)


def initialize_database():
    conn = get_connection()

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT,
                score INTEGER,
                tier TEXT,
                scanned_at TEXT
            )
        """)

        columns = table_columns(conn, "scan_history")

        required = {
            "domain": "TEXT",
            "score": "INTEGER",
            "tier": "TEXT",
            "scanned_at": "TEXT"
        }

        for column, dtype in required.items():
            if column not in columns:
                conn.execute(
                    f"ALTER TABLE scan_history ADD COLUMN {column} {dtype}"
                )

        # Recalculate all existing scan classifications.
        conn.execute("""
            UPDATE scan_history
            SET tier = CASE
                WHEN score >= 60 THEN 'HIGH RISK'
                WHEN score >= 30 THEN 'SUSPICIOUS'
                ELSE 'LOW RISK'
            END
            WHERE score IS NOT NULL
        """)

        migrate_feedback(conn)
        migrate_support_requests(conn)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS ioc_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                risk_score INTEGER,
                risk_level TEXT,
                status TEXT DEFAULT 'New',
                analyst_notes TEXT,
                created_at TEXT,
                updated_at TEXT,
                UNIQUE(domain)
            )
        """)

        # Update old IOC risk classifications.
        conn.execute("""
            UPDATE ioc_records
            SET risk_level = CASE
                WHEN risk_score >= 60 THEN 'HIGH RISK'
                WHEN risk_score >= 30 THEN 'SUSPICIOUS'
                ELSE 'LOW RISK'
            END
            WHERE risk_score IS NOT NULL
        """)

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


initialize_database()


# =========================================================
# 3. PREMIUM THEME
# =========================================================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&display=swap');

:root {
    --bg: #090914;
    --sidebar: #10101f;
    --card: #17172b;
    --purple: #a78bfa;
    --pink: #ec4899;
    --blue: #38bdf8;
    --green: #34d399;
    --yellow: #fbbf24;
    --red: #fb7185;
    --text: #f5f3ff;
    --muted: #aaa6c1;
}

html, body, [class*="css"] {
    font-family: 'DM Sans', sans-serif;
}

.stApp {
    background:
        radial-gradient(ellipse at 10% 5%, rgba(124,58,237,.23), transparent 35%),
        radial-gradient(ellipse at 90% 10%, rgba(14,165,233,.17), transparent 35%),
        radial-gradient(ellipse at 65% 90%, rgba(219,39,119,.12), transparent 35%),
        #090914;
    color: var(--text);
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1500px;
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg,#17132b,#10101f 45%,#171024);
    border-right: 1px solid rgba(167,139,250,.25);
}

h1, h2, h3 {
    font-family: 'Space Grotesk', sans-serif !important;
    color: var(--text) !important;
}

h1 {
    font-size: 36px !important;
    font-weight: 700 !important;
    background: linear-gradient(90deg,#fff,#c4b5fd,#67e8f9,#f0abfc);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
}

h2 { font-size: 26px !important; }
h3 { font-size: 19px !important; }

p, label { color: #d7d3e8; }

.brand-name {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 25px;
    font-weight: 700;
    background: linear-gradient(90deg,#c4b5fd,#67e8f9,#f0abfc);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}

.brand-sub {
    font-size: 10px;
    letter-spacing: 2px;
    color: #b7afd2;
    margin-top: 5px;
}

.muted, .page-subtitle {
    color: var(--muted);
    font-size: 13px;
}

.page-subtitle {
    font-size: 14px;
    margin-top: -12px;
    margin-bottom: 25px;
}

[data-testid="stMetric"] {
    background: linear-gradient(
        135deg,
        rgba(124,58,237,.20),
        rgba(14,165,233,.10),
        rgba(219,39,119,.10)
    ), #17172a;
    border: 1px solid rgba(167,139,250,.24);
    padding: 21px;
    border-radius: 17px;
    min-height: 125px;
    transition: all .3s ease;
}

[data-testid="stMetric"]:hover {
    transform: translateY(-5px);
    border-color: #c4b5fd;
    box-shadow: 0 0 20px rgba(167,139,250,.25);
}

[data-testid="stMetricLabel"] { color: #bcb6d3 !important; }

[data-testid="stMetricValue"] {
    color: white !important;
    font-family: 'Space Grotesk', sans-serif;
    font-weight: 700;
}

.stButton > button,
.stDownloadButton > button,
.stFormSubmitButton > button {
    background: linear-gradient(110deg,#7046e8,#9b5de5,#d946ef,#3b82f6);
    background-size: 250% 250%;
    color: white !important;
    border: 1px solid rgba(255,255,255,.15);
    border-radius: 11px;
    font-weight: 700;
    min-height: 43px;
    transition: all .3s ease;
}

.stButton > button:hover,
.stDownloadButton > button:hover,
.stFormSubmitButton > button:hover {
    border: 1px solid #e9d5ff;
    transform: translateY(-3px);
    box-shadow: 0 0 20px rgba(168,85,247,.35);
}

.stTextInput input,
.stTextArea textarea {
    background: #17172b !important;
    color: white !important;
    border: 1px solid rgba(167,139,250,.25) !important;
    border-radius: 10px !important;
}

[data-baseweb="select"] > div {
    background: #17172b !important;
    border-color: rgba(167,139,250,.25) !important;
}

[data-testid="stDataFrame"] {
    border: 1px solid rgba(167,139,250,.22);
    border-radius: 13px;
}

.stProgress > div > div > div > div {
    background: linear-gradient(90deg,#7c3aed,#d946ef,#38bdf8);
}

hr { border-color: rgba(167,139,250,.18); }

[data-testid="stExpander"] {
    background: rgba(23,23,43,.92);
    border: 1px solid rgba(167,139,250,.20);
    border-radius: 13px;
}

[data-testid="stVerticalBlockBorderWrapper"] {
    border-color: rgba(167,139,250,.20) !important;
    border-radius: 15px;
}

.footer {
    text-align: center;
    color: #89839f;
    font-size: 12px;
    padding-top: 35px;
}

@media (prefers-reduced-motion: reduce) {
    *,*::before,*::after {
        animation-duration: .01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: .01ms !important;
    }
}
</style>
""", unsafe_allow_html=True)


# =========================================================
# 4. COMMON HELPER FUNCTIONS
# =========================================================

def valid_domain(domain):
    domain = str(domain).strip().lower()

    if len(domain) > 253:
        return False

    pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )

    return bool(re.match(pattern, domain))


def safe_int(value, default=0):
    try:
        return int(float(value))
    except (ValueError, TypeError):
        return default


def risk_level(score):
    if score >= HIGH_LIMIT:
        return "HIGH RISK"
    elif score >= LOW_LIMIT:
        return "SUSPICIOUS"
    return "LOW RISK"


def risk_color(score):
    if score >= HIGH_LIMIT:
        return "#FB7185"
    elif score >= LOW_LIMIT:
        return "#FBBF24"
    return "#34D399"


def normalize_reasons(reasons):
    if isinstance(reasons, str):
        return [
            item.strip()
            for item in reasons.split(";")
            if item.strip()
        ]

    if isinstance(reasons, list):
        return reasons

    return ["No strong warning indicators detected"]


def scan_domain(domain):
    domain = str(domain).strip().lower()

    if not valid_domain(domain):
        raise ValueError(
            "Enter a valid domain, for example example.com."
        )

    result = score_domain(domain)

    if not isinstance(result, dict):
        raise ValueError("Unexpected scoring engine response.")

    score = max(
        0,
        min(100, safe_int(result.get("score", 0)))
    )

    result["domain"] = result.get("domain", domain)
    result["score"] = score
    result["tier"] = risk_level(score)
    result["reasons"] = normalize_reasons(
        result.get("reasons", [])
    )

    return result


def save_scan(domain, score, tier):
    conn = get_connection()

    try:
        conn.execute("""
            INSERT INTO scan_history
            (domain, score, tier, scanned_at)
            VALUES (?, ?, ?, ?)
        """, (
            domain,
            score,
            tier,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        conn.commit()

    finally:
        conn.close()


def get_history():
    conn = get_connection()

    try:
        df = pd.read_sql_query(
            "SELECT * FROM scan_history ORDER BY id DESC",
            conn
        )
    finally:
        conn.close()

    for col in ["domain", "score", "tier", "scanned_at"]:
        if col not in df.columns:
            df[col] = None

    return df


def load_dataset():
    if not os.path.exists(DATA_PATH):
        return pd.DataFrame()

    try:
        return pd.read_csv(DATA_PATH)
    except Exception:
        return pd.DataFrame()


def page_header(title, subtitle):
    st.title(title)
    st.markdown(
        f'<div class="page-subtitle">{subtitle}</div>',
        unsafe_allow_html=True
    )


def section(title, description=None):
    st.subheader(title)

    if description:
        st.caption(description)


def show_table(df):
    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True
    )


def download_csv(df, filename):
    st.download_button(
        "⬇️ Download CSV",
        data=df.to_csv(index=False).encode("utf-8"),
        file_name=filename,
        mime="text/csv"
    )


# =========================================================
# 5. INVESTIGATION REPORT HELPERS
# =========================================================

def investigation_summary(score, domain):

    if score >= HIGH_LIMIT:
        return (
            f"{domain} has been classified as HIGH RISK based on "
            "the suspicious indicators identified by the scoring rules. "
            "Manual security investigation is strongly recommended."
        )

    elif score >= LOW_LIMIT:
        return (
            f"{domain} has been classified as SUSPICIOUS. "
            "Some domain characteristics require additional verification "
            "before determining whether the domain is malicious."
        )

    return (
        f"{domain} has been classified as LOW RISK. "
        "No strong suspicious indicators were identified by the "
        "current scoring rules. This does not guarantee that the "
        "domain is safe."
    )


def analyst_recommendations(score):

    if score >= HIGH_LIMIT:
        return [
            "Prioritize the domain for manual security investigation.",
            "Verify domain ownership and registration information.",
            "Review DNS records and associated infrastructure.",
            "Investigate possible brand impersonation or phishing indicators.",
            "Avoid sharing sensitive information until the domain is verified."
        ]

    elif score >= LOW_LIMIT:
        return [
            "Review the suspicious indicators identified by the scoring rules.",
            "Verify the domain using trusted sources.",
            "Check DNS and RDAP registration information.",
            "Investigate possible spelling manipulation or impersonation.",
            "Monitor the domain for additional suspicious evidence."
        ]

    return [
        "Verify that the domain belongs to the expected organization.",
        "Review the website before sharing sensitive information.",
        "Check DNS and registration information when necessary.",
        "Continue monitoring if new suspicious indicators are reported."
    ]


# =========================================================
# 6. IOC MANAGEMENT HELPERS
# =========================================================

def save_ioc(domain, score, tier, notes=""):
    conn = get_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        conn.execute("""
            INSERT INTO ioc_records
            (
                domain, risk_score, risk_level, status,
                analyst_notes, created_at, updated_at
            )
            VALUES (?, ?, ?, 'New', ?, ?, ?)

            ON CONFLICT(domain) DO UPDATE SET
                risk_score = excluded.risk_score,
                risk_level = excluded.risk_level,

                analyst_notes = CASE
                    WHEN excluded.analyst_notes != ''
                    THEN excluded.analyst_notes
                    ELSE ioc_records.analyst_notes
                END,

                updated_at = excluded.updated_at
        """, (domain, score, tier, notes, now, now))

        conn.commit()

    finally:
        conn.close()


def get_iocs():
    conn = get_connection()

    try:
        df = pd.read_sql_query("""
            SELECT * FROM ioc_records
            ORDER BY updated_at DESC
        """, conn)
    finally:
        conn.close()

    return df


def update_ioc(ioc_id, status, notes):
    conn = get_connection()

    try:
        cursor = conn.execute("""
            UPDATE ioc_records
            SET status = ?,
                analyst_notes = ?,
                updated_at = ?
            WHERE id = ?
        """, (
            status,
            notes,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            int(ioc_id)
        ))

        conn.commit()
        return cursor.rowcount > 0

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


def delete_ioc(ioc_id):
    conn = get_connection()

    try:
        cursor = conn.execute(
            "DELETE FROM ioc_records WHERE id = ?",
            (int(ioc_id),)
        )

        conn.commit()
        return cursor.rowcount > 0

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# =========================================================
# 7. SIDEBAR
# =========================================================

with st.sidebar:

    st.markdown("""
    <div class="brand-name">🛡️ DOMAIN GUARD</div>
    <div class="brand-sub">THREAT INTELLIGENCE PLATFORM</div>
    """, unsafe_allow_html=True)

    st.divider()
    st.caption("WORKSPACE")

    page = st.radio(
        "Navigation",
        [
            "Overview",
            "Domain Scanner",
            "Bulk Analysis",
            "Threat Intelligence",
            "IOC Management",
            "Brand Intelligence",
            "System Guide",
            "Help & Support"
        ],
        label_visibility="collapsed"
    )

    st.divider()
    st.caption("SYSTEM STATUS")
    st.success("Application ready")
    st.caption("Domain Guard v2.0")


# =========================================================
# 8. PAGE TRANSITION
# =========================================================

if "previous_page" not in st.session_state:
    st.session_state["previous_page"] = None

if "page_animation_id" not in st.session_state:
    st.session_state["page_animation_id"] = 0

if st.session_state["previous_page"] != page:
    st.session_state["page_animation_id"] += 1
    st.session_state["previous_page"] = page

animation_id = st.session_state["page_animation_id"]

st.markdown(
    f"""
    <style>
    @keyframes pageTransition{animation_id} {{
        0% {{
            opacity: 0;
            transform: translateY(25px) scale(.97);
        }}
        100% {{
            opacity: 1;
            transform: translateY(0) scale(1);
        }}
    }}

    [data-testid="stMainBlockContainer"] {{
        animation: pageTransition{animation_id} .6s ease;
    }}
    </style>
    """,
    unsafe_allow_html=True
)


# =========================================================
# 9. OVERVIEW
# =========================================================

if page == "Overview":

    page_header(
        "Security Overview",
        "Your domain threat intelligence workspace."
    )

    dataset = load_dataset()
    history = get_history()
    iocs = get_iocs()

    scores = pd.to_numeric(
        history["score"],
        errors="coerce"
    )

    total_scans = len(history)

    high = int((scores >= HIGH_LIMIT).sum())

    medium = int(
        ((scores >= LOW_LIMIT) & (scores < HIGH_LIMIT)).sum()
    )

    low = int((scores < LOW_LIMIT).sum())

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Dataset Records", f"{len(dataset):,}")
    c2.metric("Domains Scanned", f"{total_scans:,}")
    c3.metric("High Risk", high)
    c4.metric("Saved IOCs", len(iocs))

    st.write("")

    left, right = st.columns([1.5, 1])

    with left:
        with st.container(border=True):

            section(
                "Recent Scan Activity",
                "Latest domains analyzed in your local environment."
            )

            if history.empty:
                st.info(
                    "No scans available. Start with Domain Scanner."
                )
            else:
                recent = history[
                    ["domain", "score", "tier", "scanned_at"]
                ].head(8)

                show_table(recent)

    with right:
        with st.container(border=True):

            section("Risk Distribution")

            if total_scans:

                chart_data = pd.DataFrame({
                    "Risk Level": [
                        "Low Risk",
                        "Suspicious",
                        "High Risk"
                    ],
                    "Domains": [low, medium, high]
                })

                st.bar_chart(
                    chart_data.set_index("Risk Level")
                )

            else:
                st.info(
                    "Scan domains to view risk distribution."
                )

    st.write("")
    section(
        "Security Workspace",
        "Available investigation tools."
    )

    a, b, c = st.columns(3)

    with a:
        with st.container(border=True):
            st.subheader("🔎 Domain Scanner")
            st.caption(
                "Analyze a domain and view its risk score."
            )

    with b:
        with st.container(border=True):
            st.subheader("📊 Bulk Analysis")
            st.caption(
                "Analyze multiple domains in one operation."
            )

    with c:
        with st.container(border=True):
            st.subheader("🧠 Brand Intelligence")
            st.caption(
                "Identify possible brand impersonation patterns."
            )


# =========================================================
# 10. DOMAIN SCANNER
# =========================================================

elif page == "Domain Scanner":

    page_header(
        "Domain Security Scanner",
        "Evaluate suspicious domain characteristics using evidence-based scoring rules."
    )

    with st.container(border=True):

        section(
            "🔍 Domain Investigation",
            "Enter a domain name to begin security analysis."
        )

        with st.form("scanner_form"):

            domain_input = st.text_input(
                "Domain name",
                placeholder="example.com"
            )

            x, y = st.columns(2)

            with x:
                include_dns = st.checkbox(
                    "Enable DNS resolution",
                    value=True
                )

            with y:
                include_age = st.checkbox(
                    "Enable RDAP domain age lookup",
                    value=False
                )

            submit = st.form_submit_button(
                "🚀 Analyze Domain",
                use_container_width=True
            )

    if submit:

        try:

            with st.spinner(
                "🔍 Analyzing domain security signals..."
            ):

                result = scan_domain(domain_input)
                brand_result = analyze_brand(result["domain"])

                save_scan(
                    result["domain"],
                    result["score"],
                    result["tier"]
                )

            st.session_state["latest_scan"] = result
            st.session_state["latest_brand_result"] = brand_result
            st.session_state["dns_enabled"] = include_dns
            st.session_state["age_enabled"] = include_age

            st.session_state["scan_timestamp"] = (
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            )

            st.success("Domain analysis completed.")

        except Exception as error:
            st.error(str(error))

    if "latest_scan" in st.session_state:

        result = st.session_state["latest_scan"]

        score = result["score"]
        domain = result["domain"]
        color = risk_color(score)

        reasons = normalize_reasons(
            result.get("reasons", [])
        )

        brand_result = st.session_state.get(
            "latest_brand_result"
        )

        scan_timestamp = st.session_state.get(
            "scan_timestamp",
            "Not available"
        )

        st.divider()
        section("Analysis Results")

        score_col, details_col = st.columns([1, 2])

        with score_col:

            with st.container(border=True):

                st.caption("SECURITY RISK SCORE")

                st.markdown(
                    f"""
                    <h1 style="
                        font-size:64px;
                        text-align:center;
                        color:{color};
                        margin:5px 0;
                        -webkit-text-fill-color:{color};
                    ">{score}</h1>
                    """,
                    unsafe_allow_html=True
                )

                st.progress(score / 100)

                st.markdown(
                    f"""
                    <h3 style="text-align:center;color:{color};">
                    {risk_level(score)}
                    </h3>
                    """,
                    unsafe_allow_html=True
                )

                st.caption(domain)

        with details_col:

            with st.container(border=True):

                st.subheader("Security Assessment")

                st.caption(
                    "Observations generated by the domain risk-scoring engine."
                )

                for reason in reasons:
                    st.warning(reason, icon="⚠️")

        # TECHNICAL SECURITY SIGNALS

        with st.container(border=True):

            section(
                "Technical Security Signals",
                "Domain-level indicators extracted by the analysis engine."
            )

            try:

                signals = signal_table(domain)

                if isinstance(signals, dict):

                    signal_df = pd.DataFrame(
                        list(signals.items()),
                        columns=["Signal", "Observation"]
                    )

                elif isinstance(signals, pd.DataFrame):
                    signal_df = signals

                else:
                    signal_df = pd.DataFrame(signals)

                show_table(signal_df)

            except Exception as error:
                st.warning(
                    f"Signal information unavailable: {error}"
                )

        # BRAND INTELLIGENCE

        if brand_result:

            with st.container(border=True):

                section(
                    "🧠 Brand Impersonation Intelligence",
                    "Checks for brand similarity, typosquatting and suspicious keywords."
                )

                b1, b2, b3 = st.columns(3)

                b1.metric(
                    "Matched Brand",
                    brand_result.get("matched_brand") or "None"
                )

                b2.metric(
                    "Similarity",
                    f'{brand_result.get("similarity", 0)}%'
                )

                b3.metric(
                    "Assessment",
                    brand_result.get(
                        "classification",
                        "Not available"
                    )
                )

                st.progress(
                    min(
                        1.0,
                        safe_int(
                            brand_result.get("similarity", 0)
                        ) / 100
                    )
                )

                if brand_result.get("official_domain_match"):

                    st.success(
                        "This domain matches an official-domain reference "
                        "in the local reference list."
                    )

                elif brand_result.get("is_suspicious"):

                    st.warning(
                        "Potential brand impersonation indicators detected. "
                        "Manual verification is required."
                    )

                else:

                    st.info(
                        "No strong brand impersonation pattern was identified."
                    )

                if brand_result.get("signals"):

                    st.markdown("### Detected Signals")

                    for signal in brand_result["signals"]:
                        st.warning(signal, icon="⚠️")

                if brand_result.get("keywords"):

                    st.markdown("### Suspicious Keywords")

                    st.write(
                        ", ".join(brand_result["keywords"])
                    )

                st.caption(
                    "Brand similarity is an investigation signal, not proof "
                    "of phishing. The official-domain reference list is limited."
                )

        # DNS CHECK

        if st.session_state.get("dns_enabled", False):

            with st.container(border=True):

                section("DNS Resolution")

                try:

                    with st.spinner("Checking DNS records..."):
                        st.write(dns_check(domain))

                except Exception as error:
                    st.warning(
                        f"DNS check unavailable: {error}"
                    )

        # RDAP CHECK

        if st.session_state.get("age_enabled", False):

            with st.container(border=True):

                section("Domain Registration Age")

                try:

                    with st.spinner(
                        "Retrieving domain registration information..."
                    ):

                        age = domain_age_days(domain)

                    if age is not None:
                        st.metric("Domain Age", f"{age} days")
                    else:
                        st.info("RDAP information unavailable.")

                except Exception as error:
                    st.warning(
                        f"RDAP lookup unavailable: {error}"
                    )

        st.divider()

        # INVESTIGATION REPORT

        with st.container(border=True):

            section(
                "📋 Domain Investigation Report",
                "Consolidated security findings and recommended analyst actions."
            )

            summary = investigation_summary(score, domain)
            recommendations = analyst_recommendations(score)

            st.markdown("### Investigation Summary")
            st.write(summary)

            st.divider()

            r1, r2, r3 = st.columns(3)

            r1.metric("Risk Score", f"{score}/100")
            r2.metric(
                "Classification",
                risk_level(score)
            )
            r3.metric(
                "Indicators Identified",
                len(reasons)
            )

            st.divider()
            st.markdown("### 🔍 Identified Security Indicators")

            for index, reason in enumerate(reasons, start=1):
                st.warning(
                    f"Indicator {index}: {reason}",
                    icon="⚠️"
                )

            st.divider()
            st.markdown("### 🧠 Recommended Analyst Actions")

            for index, action in enumerate(
                recommendations,
                start=1
            ):
                st.markdown(f"**{index}.** {action}")

            st.divider()
            st.markdown("### Investigation Conclusion")

            if score >= HIGH_LIMIT:

                st.error(
                    "Priority: HIGH — Manual security investigation strongly recommended."
                )

            elif score >= LOW_LIMIT:

                st.warning(
                    "Priority: MEDIUM — Additional verification recommended."
                )

            else:

                st.success(
                    "Priority: LOW — No strong suspicious indicators identified."
                )

            st.caption(
                "Disclaimer: This report is generated using configured "
                "scoring rules and available technical observations. "
                "It is not proof of malicious activity or a guarantee "
                "of domain safety."
            )

        # IOC SAVE

        with st.container(border=True):

            section(
                "📌 IOC Management",
                "Save this domain for further security investigation."
            )

            ioc_notes = st.text_area(
                "Initial Analyst Notes",
                placeholder="Enter investigation observations...",
                key="ioc_initial_notes"
            )

            if st.button(
                "➕ Add Domain to IOC List",
                use_container_width=True
            ):

                try:

                    save_ioc(
                        domain,
                        score,
                        risk_level(score),
                        ioc_notes
                    )

                    st.success(
                        f"{domain} saved to IOC Management."
                    )

                except Exception as error:
                    st.error(f"Unable to save IOC: {error}")

        # ANALYST FEEDBACK

        with st.container(border=True):

            section("Analyst Feedback")

            with st.form("feedback_form"):

                feedback_type = st.selectbox(
                    "Assessment accuracy",
                    [
                        "Accurate",
                        "False Positive",
                        "False Negative",
                        "Needs Review"
                    ]
                )

                comments = st.text_area(
                    "Comments",
                    placeholder="Share your observations..."
                )

                feedback_submit = st.form_submit_button(
                    "Submit Feedback"
                )

            if feedback_submit:

                conn = get_connection()

                try:

                    conn.execute("""
                        INSERT INTO feedback
                        (domain, feedback, comments, submitted_at)
                        VALUES (?, ?, ?, ?)
                    """, (
                        domain,
                        feedback_type,
                        comments,
                        datetime.now().strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                    ))

                    conn.commit()
                    st.success("Feedback saved successfully.")

                except Exception as error:

                    conn.rollback()

                    st.error(
                        f"Unable to save feedback: {error}"
                    )

                finally:
                    conn.close()

        # DOWNLOAD REPORT

        report = pd.DataFrame([{
            "Domain": domain,
            "Risk Score": score,
            "Risk Classification": risk_level(score),
            "Investigation Summary": investigation_summary(
                score, domain
            ),
            "Identified Indicators": "; ".join(reasons),
            "Matched Brand": (
                brand_result.get("matched_brand")
                if brand_result else None
            ),
            "Brand Similarity": (
                brand_result.get("similarity")
                if brand_result else None
            ),
            "Brand Classification": (
                brand_result.get("classification")
                if brand_result else None
            ),
            "Recommended Actions": "; ".join(
                analyst_recommendations(score)
            ),
            "Scan Time": scan_timestamp
        }])

        download_csv(
            report,
            f"{domain}_investigation_report.csv"
        )


# =========================================================
# 11. BULK ANALYSIS
# =========================================================

elif page == "Bulk Analysis":

    page_header(
        "Bulk Domain Analysis",
        "Evaluate multiple domains through a single analysis workflow."
    )

    with st.container(border=True):

        section(
            "Bulk Input",
            "Paste domain names or upload a CSV file."
        )

        input_method = st.radio(
            "Input method",
            ["Paste Domains", "Upload CSV"],
            horizontal=True
        )

        domains = []

        if input_method == "Paste Domains":

            raw = st.text_area(
                "Domain list",
                placeholder="google.com\nexample.com\nsritcbe.ac.in",
                height=160
            )

            domains = [
                item.strip().lower()
                for item in raw.splitlines()
                if item.strip()
            ]

        else:

            uploaded = st.file_uploader(
                "Upload CSV",
                type=["csv"]
            )

            if uploaded:

                try:

                    file_df = pd.read_csv(uploaded)

                    if file_df.empty:

                        st.warning("The uploaded CSV is empty.")

                    elif "domain" in file_df.columns:

                        values = file_df["domain"]

                    else:

                        values = file_df.iloc[:, 0]

                    if not file_df.empty:
                        domains = (
                            values.dropna()
                            .astype(str)
                            .tolist()
                        )

                except Exception as error:
                    st.error(f"CSV error: {error}")

        st.caption(f"Domains detected: {len(domains)}")

        start = st.button(
            "🚀 Start Bulk Analysis",
            use_container_width=True
        )

    if start:

        if not domains:

            st.warning("Enter at least one domain.")

        elif len(domains) > 10000:

            st.error(
                "Maximum 1,000 domains allowed per batch."
            )

        else:

            results = []

            progress = st.progress(0)
            status = st.empty()

            for i, domain in enumerate(domains):

                try:

                    result = scan_domain(domain)

                    results.append({
                        "Domain": result["domain"],
                        "Score": result["score"],
                        "Risk Level": result["tier"],
                        "Reasons": "; ".join(
                            result["reasons"]
                        )
                    })

                    save_scan(
                        result["domain"],
                        result["score"],
                        result["tier"]
                    )

                except Exception as error:

                    results.append({
                        "Domain": domain,
                        "Score": None,
                        "Risk Level": "Invalid / Error",
                        "Reasons": str(error)
                    })

                progress.progress(
                    (i + 1) / len(domains)
                )

                status.caption(
                    f"Analyzing {i + 1} / {len(domains)}"
                )

            st.session_state["bulk_results"] = pd.DataFrame(
                results
            )

            status.success("Bulk analysis completed.")

    if "bulk_results" in st.session_state:

        bulk = st.session_state["bulk_results"]

        st.divider()
        section("Analysis Results")

        numeric_scores = pd.to_numeric(
            bulk["Score"],
            errors="coerce"
        ).dropna()

        a, b, c, d = st.columns(4)

        a.metric("Total Domains", len(bulk))

        b.metric(
            "High Risk",
            int((numeric_scores >= HIGH_LIMIT).sum())
        )

        c.metric(
            "Suspicious",
            int(
                (
                    (numeric_scores >= LOW_LIMIT)
                    & (numeric_scores < HIGH_LIMIT)
                ).sum()
            )
        )

        d.metric(
            "Valid Results",
            len(numeric_scores)
        )

        show_table(bulk)

        download_csv(
            bulk,
            "domain_guard_bulk_report.csv"
        )


# =========================================================
# 12. THREAT INTELLIGENCE
# =========================================================

elif page == "Threat Intelligence":

    page_header(
        "Threat Intelligence",
        "Explore available domain data and local security observations."
    )

    dataset = load_dataset()

    if dataset.empty:

        st.warning(
            "Dataset unavailable. Check data/scored.csv."
        )

    else:

        a, b, c = st.columns(3)

        a.metric("Dataset Records", len(dataset))
        b.metric("Available Features", len(dataset.columns))
        c.metric(
            "Missing Values",
            int(dataset.isnull().sum().sum())
        )

        st.divider()

        with st.container(border=True):

            section(
                "Dataset Explorer",
                "Search and filter your available dataset."
            )

            search_col = st.selectbox(
                "Search by column",
                ["All Columns"] + list(dataset.columns)
            )

            query = st.text_input(
                "Search",
                placeholder="Enter keyword..."
            )

            filtered = dataset.copy()

            if query:

                if search_col == "All Columns":

                    mask = filtered.astype(str).apply(
                        lambda col: col.str.contains(
                            query,
                            case=False,
                            na=False
                        )
                    ).any(axis=1)

                    filtered = filtered[mask]

                else:

                    filtered = filtered[
                        filtered[search_col].astype(str).str.contains(
                            query,
                            case=False,
                            na=False
                        )
                    ]

            st.caption(
                f"Showing {len(filtered)} of {len(dataset)} records."
            )

            show_table(filtered)

            download_csv(
                filtered,
                "domain_guard_dataset.csv"
            )

    st.divider()
    section("Local Scan History")

    history = get_history()

    if history.empty:
        st.info("No previous scans available.")
    else:
        show_table(history)


# =========================================================
# 13. IOC MANAGEMENT
# =========================================================

elif page == "IOC Management":

    page_header(
        "IOC Management",
        "Manage suspicious domain indicators and investigation status."
    )

    if st.session_state.get("ioc_flash"):

        st.success(st.session_state["ioc_flash"])
        del st.session_state["ioc_flash"]

    iocs = get_iocs()
    total = len(iocs)

    new_count = (
        int((iocs["status"] == "New").sum())
        if total else 0
    )

    investigating = (
        int((iocs["status"] == "Investigating").sum())
        if total else 0
    )

    confirmed = (
        int((iocs["status"] == "Confirmed Malicious").sum())
        if total else 0
    )

    false_positive = (
        int((iocs["status"] == "False Positive").sum())
        if total else 0
    )

    a, b, c, d, e = st.columns(5)

    a.metric("Total IOCs", total)
    b.metric("New", new_count)
    c.metric("Investigating", investigating)
    d.metric("Confirmed", confirmed)
    e.metric("False Positive", false_positive)

    st.divider()

    section(
        "📋 IOC Repository",
        "All domains saved from the Domain Scanner."
    )

    if iocs.empty:

        st.info(
            "No IOC records found. Scan a domain and add it to your IOC list."
        )

    else:

        filter_status = st.selectbox(
            "Filter by investigation status",
            [
                "All",
                "New",
                "Investigating",
                "Confirmed Malicious",
                "False Positive",
                "Closed"
            ]
        )

        filtered = iocs.copy()

        if filter_status != "All":
            filtered = filtered[
                filtered["status"] == filter_status
            ]

        display_columns = [
            "id",
            "domain",
            "risk_score",
            "risk_level",
            "status",
            "created_at"
        ]

        st.dataframe(
            filtered[display_columns],
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "⬇️ Export IOC Records",
            data=filtered.to_csv(index=False).encode("utf-8"),
            file_name="domain_guard_ioc_records.csv",
            mime="text/csv"
        )

    st.divider()

    section(
        "🔎 Investigate / Update IOC",
        "Select a saved domain to update its investigation."
    )

    if not iocs.empty:

        ioc_options = {
            f"{row['domain']} | {row['status']} | ID {row['id']}":
            int(row["id"])
            for _, row in iocs.iterrows()
        }

        selected_label = st.selectbox(
            "Select Domain",
            list(ioc_options.keys())
        )

        selected_id = ioc_options[selected_label]

        selected_ioc = iocs[
            iocs["id"] == selected_id
        ].iloc[0]

        st.write(
            "**Domain:**",
            selected_ioc["domain"]
        )

        st.write(
            "**Risk Score:**",
            selected_ioc["risk_score"]
        )

        st.write(
            "**Risk Level:**",
            selected_ioc["risk_level"]
        )

        st.write(
            "**Current Status:**",
            selected_ioc["status"]
        )

        statuses = [
            "New",
            "Investigating",
            "Confirmed Malicious",
            "False Positive",
            "Closed"
        ]

        current_status = selected_ioc["status"]

        if current_status not in statuses:
            current_status = "New"

        with st.form("update_ioc_form"):

            new_status = st.selectbox(
                "Investigation Status",
                statuses,
                index=statuses.index(current_status)
            )

            existing_notes = (
                selected_ioc["analyst_notes"] or ""
            )

            new_notes = st.text_area(
                "Analyst Notes",
                value=existing_notes,
                height=120
            )

            update_button = st.form_submit_button(
                "💾 Update Investigation",
                use_container_width=True
            )

            if update_button:

                try:

                    updated = update_ioc(
                        selected_id,
                        new_status,
                        new_notes
                    )

                    if updated:

                        st.session_state["ioc_flash"] = (
                            "IOC investigation updated successfully."
                        )

                    else:

                        st.session_state["ioc_flash"] = (
                            "No IOC record was updated. Please refresh and try again."
                        )

                    st.rerun()

                except Exception as error:
                    st.error(
                        f"Unable to update IOC: {error}"
                    )

        st.divider()
        section("Delete IOC")

        st.warning(
            "Deleting an IOC permanently removes its repository record. "
            "It does not delete the original scan history."
        )

        confirm_delete = st.checkbox(
            f"Confirm deletion of {selected_ioc['domain']}"
        )

        if st.button(
            "🗑️ Delete Selected IOC",
            disabled=not confirm_delete
        ):

            try:

                deleted = delete_ioc(selected_id)

                if deleted:

                    st.session_state["ioc_flash"] = (
                        "IOC record deleted successfully."
                    )

                else:

                    st.session_state["ioc_flash"] = (
                        "IOC record was not found."
                    )

                st.rerun()

            except Exception as error:
                st.error(
                    f"Unable to delete IOC: {error}"
                )

    else:

        st.caption(
            "IOC investigation controls will appear after adding a domain."
        )

    st.divider()
    section("Investigation Status Guide")

    status_descriptions = [
        (
            "New",
            "Domain has been added to the IOC repository and is awaiting review."
        ),
        (
            "Investigating",
            "Analyst is reviewing the domain and collecting additional evidence."
        ),
        (
            "Confirmed Malicious",
            "Analyst has confirmed malicious activity using additional evidence."
        ),
        (
            "False Positive",
            "Investigation indicates that the alert was incorrectly classified."
        ),
        (
            "Closed",
            "Investigation has been completed and the record is closed."
        )
    ]

    for status_name, description in status_descriptions:

        with st.container(border=True):
            st.markdown(f"**{status_name}**")
            st.caption(description)


# =========================================================
# 14. BRAND INTELLIGENCE
# =========================================================

elif page == "Brand Intelligence":

    page_header(
        "Brand Intelligence",
        "Detect possible brand impersonation and domain typosquatting."
    )

    with st.container(border=True):

        section(
            "🔍 Brand Investigation",
            "Analyze a domain for possible brand impersonation patterns."
        )

        with st.form("brand_intelligence_form"):

            brand_domain = st.text_input(
                "Domain to investigate",
                placeholder="example-login.com"
            )

            analyze_button = st.form_submit_button(
                "🚀 Analyze Brand Similarity",
                use_container_width=True
            )

        if analyze_button:

            try:

                if not valid_domain(brand_domain):

                    st.error("Enter a valid domain name.")

                else:

                    with st.spinner(
                        "🧠 Analyzing brand similarity..."
                    ):

                        brand_result = analyze_brand(
                            brand_domain
                        )

                    st.session_state["brand_page_result"] = (
                        brand_result
                    )

                    st.success(
                        "Brand intelligence analysis completed."
                    )

            except Exception as error:
                st.error(f"Analysis failed: {error}")

    if "brand_page_result" in st.session_state:

        result = st.session_state["brand_page_result"]

        st.divider()
        section("Brand Analysis Results")

        a, b, c = st.columns(3)

        a.metric(
            "Matched Brand",
            result.get("matched_brand") or "None"
        )

        b.metric(
            "Similarity Score",
            f'{result.get("similarity", 0)}%'
        )

        c.metric(
            "Classification",
            result.get("classification", "Not available")
        )

        st.progress(
            min(
                1.0,
                safe_int(result.get("similarity", 0)) / 100
            )
        )

        st.write("")

        with st.container(border=True):

            section("Investigation Details")

            st.write(
                "**Domain:**",
                result.get("domain", "")
            )

            st.write(
                "**Matched Brand:**",
                result.get("matched_brand") or "No brand matched"
            )

            st.write(
                "**Official Reference Match:**",
                "Yes" if result.get("official_domain_match") else "No"
            )

            st.write(
                "**Potential Impersonation Indicator:**",
                "Detected" if result.get("is_suspicious") else "Not detected"
            )

        with st.container(border=True):

            section("Detected Security Signals")

            if result.get("signals"):

                for signal in result["signals"]:
                    st.warning(signal, icon="⚠️")

            else:
                st.info("No additional signals identified.")

        with st.container(border=True):

            section("Suspicious Keywords")

            if result.get("keywords"):
                st.write(", ".join(result["keywords"]))
            else:
                st.caption("No suspicious keywords detected.")

        with st.container(border=True):

            section("Analyst Interpretation")

            if result.get("official_domain_match"):

                st.success(
                    "The domain matches a locally configured official-domain "
                    "reference. This is not independent verification of ownership."
                )

            elif result.get("is_suspicious"):

                st.warning(
                    "The domain has characteristics resembling a known brand. "
                    "Investigate its ownership, website content and DNS information."
                )

            else:

                st.info(
                    "No strong brand impersonation indicators were identified. "
                    "This does not guarantee that the domain is safe."
                )

            st.caption(
                "This feature performs local string-similarity and keyword "
                "analysis. It does not query live threat feeds or automatically "
                "block domains."
            )

        report = pd.DataFrame([{
            "Domain": result.get("domain"),
            "Matched Brand": result.get("matched_brand"),
            "Similarity Percentage": result.get("similarity"),
            "Classification": result.get("classification"),
            "Suspicious Keywords": ", ".join(
                result.get("keywords", [])
            ),
            "Detected Signals": "; ".join(
                result.get("signals", [])
            ),
            "Official Reference Match": result.get(
                "official_domain_match"
            ),
            "Potential Impersonation": result.get(
                "is_suspicious"
            )
        }])

        download_csv(
            report,
            "domain_guard_brand_intelligence.csv"
        )


# =========================================================
# 15. SYSTEM GUIDE
# =========================================================

elif page == "System Guide":

    page_header(
        "System Guide",
        "Understand the analysis engine, scoring system and workflow."
    )

    with st.container(border=True):

        st.subheader("🛡️ About Domain Guard")

        st.write(
            "Domain Guard is a rule-based domain security assessment "
            "platform. It evaluates suspicious domain characteristics "
            "and generates a risk score to support security investigations. "
            "The result is an early-warning indicator and should be "
            "verified using additional evidence."
        )

    st.divider()
    section("Risk Classification")

    a, b, c = st.columns(3)

    with a:

        with st.container(border=True):
            st.success("LOW RISK")
            st.title("0–29")
            st.caption(
                "No strong warning indicators identified."
            )

    with b:

        with st.container(border=True):
            st.warning("SUSPICIOUS")
            st.title("30–59")
            st.caption(
                "Additional verification and investigation required."
            )

    with c:

        with st.container(border=True):
            st.error("HIGH RISK")
            st.title("60–100")
            st.caption(
                "Strong suspicious indicators identified. "
                "Manual investigation recommended."
            )

    st.divider()
    section("Analysis Workflow")

    steps = [
        (
            "01",
            "Domain Input",
            "User submits a domain."
        ),
        (
            "02",
            "Feature Extraction",
            "Domain characteristics are extracted."
        ),
        (
            "03",
            "Signal Analysis",
            "Configured security rules evaluate suspicious indicators."
        ),
        (
            "04",
            "Risk Scoring",
            "A risk score is generated from identified indicators."
        ),
        (
            "05",
            "Technical Checks",
            "Optional DNS and RDAP information is retrieved."
        ),
        (
            "06",
            "Brand Intelligence",
            "Brand similarity and suspicious patterns are analyzed."
        ),
        (
            "07",
            "Security Report",
            "Results are displayed and can be exported."
        ),
        (
            "08",
            "IOC Management",
            "Selected domains can be saved for investigation."
        )
    ]

    for number, title, description in steps:

        with st.container(border=True):

            left, right = st.columns([1, 8])

            with left:
                st.subheader(number)

            with right:
                st.markdown(f"**{title}**")
                st.caption(description)

    st.divider()
    section("Important Limitations")

    st.info(
        "A risk score is an assessment signal, not proof of malicious activity. "
        "Low risk does not guarantee safety. DNS and RDAP information may be "
        "unavailable. Brand similarity is not proof of impersonation. "
        "The scoring rules have limitations and require validation against "
        "reliable threat intelligence and verified investigation results. "
        "This application does not automatically block domains or monitor "
        "live registry traffic."
    )


# =========================================================
# 16. HELP AND SUPPORT
# =========================================================

elif page == "Help & Support":

    page_header(
        "Help & Support",
        "Learn about Domain Guard, understand its features and get assistance."
    )

    if st.session_state.get("support_flash"):

        st.success(st.session_state["support_flash"])

        st.info(
            "Your request is stored locally in the application. "
            "It is not automatically emailed to NIXI."
        )

        del st.session_state["support_flash"]

    with st.container(border=True):

        st.subheader("🛡️ About Domain Guard")

        st.markdown("""
        Domain Guard is a Domain Threat Intelligence and Early Warning
        System developed to support domain security assessment and
        cybersecurity analysis.

        The platform analyzes domain names by examining domain-related
        characteristics that may indicate suspicious or potentially
        malicious activity.

        It evaluates domain characteristics using configured security
        indicators and evidence-based scoring rules. It generates a
        risk score based on the indicators identified during analysis.

        Based on the generated score, domains are classified into three
        categories: Low Risk, Suspicious and High Risk.

        The Domain Scanner module provides individual domain assessment,
        while Bulk Analysis enables users to evaluate multiple domains
        in a single workflow.

        The Threat Intelligence module provides access to available
        dataset records and previous scan results.

        Optional DNS resolution and RDAP-based domain registration
        age checks provide additional technical context.

        The Brand Intelligence module examines possible brand
        impersonation, spelling manipulation, typosquatting and
        suspicious keywords.

        IOC Management allows selected domains to be saved for
        investigation tracking. Analysts can maintain notes and
        update the status of each saved domain.

        Overall, Domain Guard is designed to serve as an early-warning
        and investigation support tool. Its results should be treated
        as security indicators for further investigation rather than
        final confirmation that a domain is malicious.
        """)

    st.divider()

    section(
        "Frequently Asked Questions",
        "Find answers to common questions about using Domain Guard."
    )

    with st.expander("1. What is Domain Guard?"):

        st.write(
            "Domain Guard is a domain security assessment tool that "
            "identifies suspicious domain characteristics using "
            "configured risk-scoring rules."
        )

    with st.expander("2. How does the Domain Scanner work?"):

        st.write(
            "Enter a domain and start the scan. The application extracts "
            "relevant characteristics, applies the configured scoring "
            "rules and displays the result with additional technical checks."
        )

    with st.expander("3. What do the risk scores mean?"):

        st.write(
            "0–29 is Low Risk, 30–59 is Suspicious and "
            "60–100 is High Risk. These classifications are based "
            "on the configured domain risk-scoring rules."
        )

    with st.expander("4. Does a high score confirm phishing?"):

        st.write(
            "No. A high score does not guarantee that a domain is involved "
            "in phishing. It indicates that suspicious characteristics "
            "were identified and additional investigation is required."
        )

    with st.expander("5. What is Bulk Analysis?"):

        st.write(
            "Bulk Analysis allows multiple domains to be checked in one "
            "operation using pasted domain names or a CSV file."
        )

    with st.expander("6. What is DNS checking?"):

        st.write(
            "DNS checking retrieves basic DNS information about a domain. "
            "Successful DNS resolution does not mean a domain is safe."
        )

    with st.expander("7. What is RDAP?"):

        st.write(
            "RDAP stands for Registration Data Access Protocol. It can "
            "provide available domain registration information."
        )

    with st.expander("8. Can I download scan results?"):

        st.write(
            "Yes. CSV reports are available for individual scans, bulk "
            "analysis, dataset records, IOC records and brand analysis."
        )

    with st.expander("9. Does Domain Guard automatically block domains?"):

        st.write(
            "No. Domain Guard provides analysis and risk indicators. "
            "It does not automatically block domains."
        )

    with st.expander("10. What is IOC Management?"):

        st.write(
            "IOC Management allows you to save domains for further "
            "investigation, maintain notes and update investigation status."
        )

    with st.expander("11. What is Brand Intelligence?"):

        st.write(
            "Brand Intelligence examines domain names for similarity "
            "to configured brands and detects possible typosquatting "
            "or suspicious keyword patterns. It does not independently "
            "confirm malicious activity."
        )

    with st.expander("12. Where is my scan history stored?"):

        st.write(
            "Scan history, feedback, support requests and IOC records "
            "are maintained in the local SQLite database named feedback.db."
        )

    st.divider()

    section(
        "NIXI Contact Information",
        "Official contact details for .IN Registry-related enquiries."
    )

    with st.container(border=True):

        st.subheader("🌐 National Internet Exchange of India")

        st.write(
            "For queries related to .IN domain registration, "
            "domain-related support and Registry services, please "
            "contact the official NIXI support team."
        )

        st.markdown("**.IN Registry Support Email**")
        st.markdown("[support@nixi.in](mailto:support@nixi.in)")

        st.markdown("**General Enquiries**")
        st.markdown(
            "[customercare@nixi.in](mailto:customercare@nixi.in)"
        )

        st.markdown("**Official Website**")
        st.markdown("[www.nixi.in](https://www.nixi.in)")

        st.caption(
            "Note: NIXI is an external organisation contact. "
            "These details are provided for .IN Registry-related "
            "enquiries and are not a direct support channel for "
            "the Domain Guard application."
        )

    st.divider()

    with st.container(border=True):

        section(
            "Contact Application Support",
            "Submit your questions, suggestions or technical issues."
        )

        with st.form("support_form"):

            name = st.text_input("Your Name")
            email = st.text_input("Email Address")
            subject = st.text_input("Subject")

            message = st.text_area(
                "Describe your issue or question",
                height=140
            )

            submit = st.form_submit_button(
                "Submit Support Request",
                use_container_width=True
            )

        if submit:

            if not all([
                name.strip(),
                email.strip(),
                subject.strip(),
                message.strip()
            ]):

                st.warning("Please complete all fields.")

            elif not re.match(
                r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
                email.strip()
            ):

                st.warning(
                    "Please enter a valid email address."
                )

            else:

                conn = get_connection()

                try:

                    conn.execute("""
                        INSERT INTO support_requests
                        (name, email, subject, message, submitted_at)
                        VALUES (?, ?, ?, ?, ?)
                    """, (
                        name.strip(),
                        email.strip(),
                        subject.strip(),
                        message.strip(),
                        datetime.now().strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                    ))

                    conn.commit()

                    st.session_state["support_flash"] = (
                        "Your support request has been saved successfully."
                    )

                    st.rerun()

                except Exception as error:

                    conn.rollback()

                    st.error(
                        f"Unable to submit support request: {error}"
                    )

                finally:
                    conn.close()


# =========================================================
# 17. FOOTER
# =========================================================

st.divider()

st.markdown("""
<div class="footer">
    DOMAIN GUARD · DOMAIN THREAT INTELLIGENCE
    <br><br>
    Evidence-Based Domain Security Assessment
</div>
""", unsafe_allow_html=True)
