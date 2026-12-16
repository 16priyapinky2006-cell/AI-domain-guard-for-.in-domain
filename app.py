"""Domain Guard dashboard. Run: streamlit run app.py"""
import hmac
import html
import os
import sqlite3
import pandas as pd
import streamlit as st

from checker import dns_check, domain_age_days, signal_table, verdict
from features import FEATURES
from genai_summary import draft_report, summarize
from scoring import MODEL, score_domain

st.set_page_config(page_title="Domain Guard", page_icon="🛡️", layout="wide")

st.markdown("""<style>
.block-container{padding-top:1.5rem;max-width:1400px}
.hero{background:#121A33;border:1px solid #232F5C;border-radius:18px;padding:22px 26px;margin-bottom:18px}
.hero h1{margin:0;font-size:1.9rem;color:#fff}
.hero p{margin:4px 0 0;color:#A3AED8;font-size:.95rem}
.kpi{border-radius:16px;padding:18px 20px}
.kpi .l{font-size:.85rem;opacity:.9}
.kpi .v{font-size:2.1rem;font-weight:700;line-height:1.2}
.card{background:#121A33;border:1px solid #232F5C;border-radius:18px;padding:18px 20px;margin-bottom:16px}
.card h3{margin:0 0 10px;font-size:1.05rem;color:#fff}
.row{display:flex;align-items:center;gap:12px;padding:10px 0;border-top:1px solid #232F5C}
.row:first-of-type{border-top:none}
.dom{flex:1.4;font-family:monospace;color:#fff;font-size:.9rem;word-break:break-all}
.pill{min-width:40px;height:40px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:700;color:#111}
.tag{font-size:.8rem;font-weight:600;width:60px}
.why{flex:2;color:#A3AED8;font-size:.82rem}
.step{background:#121A33;border:1px solid #232F5C;border-top:4px solid var(--c);border-radius:14px;padding:16px;height:100%}
.step b{color:#fff}
.step span{color:#A3AED8;font-size:.85rem}
.ai{background:#1B2547;border:1px solid #36448A;border-radius:12px;padding:14px;margin-top:10px;color:#E8ECFF;font-size:.9rem}
.ai small{display:block;color:#A78BFA;font-weight:600;margin-bottom:6px}
</style>""", unsafe_allow_html=True)
def login_gate():
    """Optional shared password. Set DOMAIN_GUARD_PASSWORD before starting.
    If it is not set, the app is open (fine for a local demo)."""
    pw = os.getenv("DOMAIN_GUARD_PASSWORD")
    if not pw or st.session_state.get("authed"):
        return
    st.markdown('<div class="hero"><h1>🛡️ Domain Guard</h1><p>Please sign in to continue.</p></div>',
                unsafe_allow_html=True)
    entered = st.text_input("Password", type="password")
    if entered and hmac.compare_digest(entered.encode(), pw.encode()):
        st.session_state["authed"] = True
        st.rerun()
    elif entered:
        st.error("Wrong password")
    st.stop()


login_gate()
TIER_COLOR = {"High": "#FB7185", "Medium": "#FBBF24", "Low": "#34D399"}

db = sqlite3.connect("feedback.db", check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS feedback (domain TEXT PRIMARY KEY, verdict TEXT)")


def save(domain, verdict):
    db.execute("INSERT OR REPLACE INTO feedback VALUES (?, ?)", (domain, verdict))
    db.commit()


def kpi(label, value, bg, fg="#fff"):
    return f'<div class="kpi" style="background:{bg};color:{fg}"><div class="l">{label}</div><div class="v">{value}</div></div>'


def ring(score, color):
    dash = 2.51 * score
    return (f'<svg width="110" height="110" viewBox="0 0 96 96"><circle cx="48" cy="48" r="40" fill="none" stroke="#232F5C" stroke-width="10"/>'
            f'<circle cx="48" cy="48" r="40" fill="none" stroke="{color}" stroke-width="10" stroke-linecap="round" stroke-dasharray="{dash:.0f} 251" transform="rotate(-90 48 48)"/>'
            f'<text x="48" y="56" text-anchor="middle" font-size="26" font-weight="700" fill="#fff">{score}</text></svg>')


def alert_rows(d):
    out = ""
    for r in d.itertuples():
        c = TIER_COLOR[r.tier]
        out += (f'<div class="row"><div class="dom">{html.escape(r.domain)}</div>'
                f'<div class="pill" style="background:{c}">{r.score}</div>'
                f'<div class="tag" style="color:{c}">{r.tier}</div>'
                f'<div class="why">{html.escape(r.reasons)}</div></div>')
    return out


@st.cache_data(show_spinner=False)
def ai_text(domain, score, tier, reasons):
    return summarize(domain, score, tier, reasons)


def ai_box(domain, score, tier, reasons):
    text, used_ai = ai_text(domain, score, tier, reasons)
    label = "AI summary · review before use" if used_ai else "Auto summary"
    st.markdown(f'<div class="ai"><small>{label}</small>{html.escape(text)}</div>', unsafe_allow_html=True)


def signal_rows(rows):
    out = ""
    for label, value, warn in rows:
        icon, col = ("⚠", "#FBBF24") if warn else ("✓", "#34D399")
        out += (f'<div class="row"><div style="width:28px;color:{col};font-weight:700">{icon}</div>'
                f'<div style="flex:1;color:#A3AED8;font-size:.9rem">{html.escape(label)}</div>'
                f'<div style="flex:1.2;color:#fff;font-size:.9rem">{html.escape(value)}</div></div>')
    return out


def trend_svg(daily):
    """Line chart with up/down arrows (red up = more alerts, green down = fewer)."""
    vals = [int(v) for v in daily.values]
    days = [d[5:] for d in daily.index]
    W, H, L, R, T, B = 640, 250, 40, 24, 38, 36
    ymax = max(max(vals), 1) * 1.2
    n = len(vals)
    xs = [L + (W - L - R) * (i / (n - 1) if n > 1 else 0.5) for i in range(n)]
    ys = [H - B - (H - T - B) * v / ymax for v in vals]
    out = [f'<svg width="100%" viewBox="0 0 {W} {H}">']
    for g in range(5):
        gy = H - B - (H - T - B) * g / 4
        out.append(f'<line x1="{L}" y1="{gy:.0f}" x2="{W - R}" y2="{gy:.0f}" stroke="#232F5C"/>')
        out.append(f'<text x="{L - 8}" y="{gy + 4:.0f}" text-anchor="end" font-size="11" fill="#A3AED8">{ymax * g / 4:.0f}</text>')
    pts = " ".join(f"{x:.0f},{y:.0f}" for x, y in zip(xs, ys))
    out.append(f'<polygon points="{xs[0]:.0f},{H - B} {pts} {xs[-1]:.0f},{H - B}" fill="#FB7185" fill-opacity="0.12"/>')
    out.append(f'<polyline points="{pts}" fill="none" stroke="#FB7185" stroke-width="3" stroke-linejoin="round" stroke-linecap="round"/>')
    for i, (x, y, v) in enumerate(zip(xs, ys, vals)):
        diff = v - vals[i - 1] if i else 0
        out.append(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="5" fill="#0A0F1F" stroke="#FB7185" stroke-width="3"/>')
        if diff > 0:
            out.append(f'<polygon points="{x:.0f},{y - 20:.0f} {x - 6:.0f},{y - 10:.0f} {x + 6:.0f},{y - 10:.0f}" fill="#FB7185"/>')
            out.append(f'<text x="{x:.0f}" y="{y - 26:.0f}" text-anchor="middle" font-size="12" font-weight="700" fill="#FDA4AF">+{diff}</text>')
        elif diff < 0:
            out.append(f'<polygon points="{x:.0f},{y + 20:.0f} {x - 6:.0f},{y + 10:.0f} {x + 6:.0f},{y + 10:.0f}" fill="#34D399"/>')
            out.append(f'<text x="{x:.0f}" y="{y - 12:.0f}" text-anchor="middle" font-size="12" font-weight="700" fill="#6EE7B7">{diff}</text>')
        else:
            out.append(f'<text x="{x:.0f}" y="{y - 12:.0f}" text-anchor="middle" font-size="12" font-weight="700" fill="#A3AED8">{v}</text>')
        out.append(f'<text x="{x:.0f}" y="{H - 14}" text-anchor="middle" font-size="11" fill="#A3AED8">{days[i]}</text>')
    out.append('</svg>')
    return "".join(out)


try:
    df = pd.read_csv("data/scored.csv")
except FileNotFoundError:
    st.error("data/scored.csv not found. Run: python score_batch.py")
    st.stop()
df = df.merge(pd.read_sql("SELECT * FROM feedback", db), on="domain", how="left")
has_truth = "label" in df.columns and df.label.notna().any()

data_note = "test sample the model never trained on" if has_truth else "demo data"
st.markdown('<div class="hero"><h1>🛡️ Domain Guard</h1>'
            f'<p>Early warning for suspicious .IN domains · decision support only: the tool suggests, the analyst decides · {data_note}</p>'
            '<p style="color:#22D3EE;margin-top:8px">New here? Open the 📘 Guide tab to see what each feature does.</p></div>',
            unsafe_allow_html=True)

tab1, tab2, tab3 = st.tabs(["🚨 Dashboard", "🧪 Check a domain", "📘 Guide"])

# ---------------- Dashboard ----------------
with tab1:
    alerts = df[df.tier != "Low"]
    true_n, false_n = int((df.verdict == "True").sum()), int((df.verdict == "False").sum())
    precision = f"{true_n / (true_n + false_n):.0%}" if true_n + false_n else "n/a"
    k = st.columns(4)
    k[0].markdown(kpi("Domains scored", len(df), "#4F46E5"), unsafe_allow_html=True)
    k[1].markdown(kpi("High risk alerts", int((df.tier == "High").sum()), "#E11D48"), unsafe_allow_html=True)
    k[2].markdown(kpi("Pending review", int((alerts.verdict.isna()).sum()), "#FBBF24", "#3B2A00"), unsafe_allow_html=True)
    k[3].markdown(kpi("Analyst precision", precision, "#047857"), unsafe_allow_html=True)
    st.write("")

    if has_truth:
        flagged = df.tier != "Low"
        P, G = int((df.label == 1).sum()), int((df.label == 0).sum())
        tp, fp = int((flagged & (df.label == 1)).sum()), int((flagged & (df.label == 0)).sum())
        stats = [(f"{tp} of {P}", "Phishing caught", "#34D399"),
                 (f"{P - tp}", "Phishing missed", "#FBBF24"),
                 (f"{fp} of {G}", "Normal sites wrongly flagged", "#FB7185"),
                 (f"{tp / (tp + fp):.0%}" if tp + fp else "n/a", "Alerts that were right (precision)", "#22D3EE")]
        boxes = "".join(f'<div style="flex:1 1 150px;background:#1B2547;border-radius:12px;padding:12px 14px">'
                        f'<div style="font-size:1.4rem;font-weight:700;color:{c}">{v}</div>'
                        f'<div style="font-size:.8rem;color:#A3AED8">{t}</div></div>' for v, t, c in stats)
        st.markdown('<div class="card"><h3>What are these domains? How did the model do?</h3>'
                    f'<div style="color:#A3AED8;font-size:.9rem;margin-bottom:12px">These <b style="color:#fff">{len(df)}</b> domains were kept aside '
                    f'and never used to train the model. <b style="color:#fff">{P}</b> are known phishing URLs from the OpenPhish feed and '
                    f'<b style="color:#fff">{G}</b> are normal sites from the Tranco list. We know the real answer, so we can check the model. '
                    '"Flagged" means Medium or High risk.</div>'
                    f'<div style="display:flex;flex-wrap:wrap;gap:12px">{boxes}</div></div>', unsafe_allow_html=True)

    left, right = st.columns([3, 2])
    with left:
        st.markdown(f'<div class="card"><h3>Alert queue (top 12)</h3><div>{alert_rows(alerts.head(12))}</div></div>',
                    unsafe_allow_html=True)
        daily = alerts.assign(day=lambda d: d.seen_at.str[:10]).groupby("day").size()
        st.markdown('<div class="card"><h3>Flagged per day (simulated dates in this demo)</h3>' + trend_svg(daily) +
                    '<div style="font-size:.8rem;color:#A3AED8;margin-top:6px"><span style="color:#FB7185">▲ more alerts than the day before</span> &nbsp; '
                    '<span style="color:#34D399">▼ fewer alerts</span></div></div>', unsafe_allow_html=True)
    with right:
        pick = st.selectbox("Alert detail: choose a domain", alerts.domain)
        row = df[df.domain == pick].iloc[0]
        c = TIER_COLOR[row.tier]
        st.markdown(f'<div class="card" style="display:flex;gap:16px;align-items:center">{ring(int(row.score), c)}'
                    f'<div><div class="dom">{html.escape(pick)}</div>'
                    f'<div style="color:{c};font-weight:600;margin-top:4px">{row.tier} risk</div></div></div>',
                    unsafe_allow_html=True)
        st.write("**Why flagged**")
        for r in str(row.reasons).split("; "):
            st.write("•", r)
        ai_box(pick, int(row.score), row.tier, row.reasons)
        a, b = st.columns(2)
        if a.button("Mark true", use_container_width=True):
            save(pick, "True"); st.rerun()
        if b.button("Mark false", use_container_width=True):
            save(pick, "False"); st.rerun()
        if has_truth and pd.notna(row.label):
            st.caption("Test answer: " + ("known phishing URL from the OpenPhish feed" if row.label == 1
                                          else "normal site from the Tranco list, so this alert is a false positive"))
        if isinstance(row.verdict, str):
            st.info(f"Analyst verdict saved: {row.verdict}")
        if st.button("Draft abuse report", use_container_width=True):
            with st.spinner("Drafting (local AI, may take a few seconds)..."):
                text, used = draft_report(pick, int(row.score), row.tier, row.reasons)
            st.session_state["report"] = (pick, text, used)
        rep = st.session_state.get("report")
        if rep and rep[0] == pick:
            st.caption("AI draft · edit before sending" if rep[2] else "Template draft · edit before sending")
            edited = st.text_area("Abuse report draft", rep[1], height=240)
            st.download_button("Download report (.txt)", edited.encode(), f"abuse_report_{pick}.txt", "text/plain")

# ---------------- Check a domain ----------------
with tab2:
    q = st.text_input("Type any domain", placeholder="sbi-kyc-update.in")
    live = st.checkbox("Also run live checks (DNS + domain age, needs internet)")
    if q:
        r = score_domain(q)
        head, hc = verdict(r["score"])
        c = TIER_COLOR[r["tier"]]
        st.markdown(f'<div class="card" style="display:flex;gap:16px;align-items:center">{ring(r["score"], c)}'
                    f'<div><div class="dom">{html.escape(q)}</div>'
                    f'<div style="color:{hc};font-weight:600;margin-top:4px">{html.escape(head)}</div></div></div>',
                    unsafe_allow_html=True)
        st.markdown(f'<div class="card"><h3>Signals checked</h3><div>{signal_rows(signal_table(q))}</div></div>',
                    unsafe_allow_html=True)
        if live:
            with st.spinner("Running live checks..."):
                ips, age = dns_check(q), domain_age_days(q)
            live_rows = [("Resolves in DNS", ", ".join(ips) if ips else "no", not ips),
                         ("Domain age", f"{age} days" if age is not None else "not available", age is not None and age < 30)]
            st.markdown(f'<div class="card"><h3>Live checks</h3><div>{signal_rows(live_rows)}</div>'
                        '<div style="color:#A3AED8;font-size:.8rem;margin-top:8px">Shown for the analyst. They are not part of the score yet. '
                        'A very new domain (under 30 days) is a warning sign.</div></div>', unsafe_allow_html=True)
        st.write("**Why:**", r["reasons"])
        ai_box(q, r["score"], r["tier"], r["reasons"])
    else:
        st.caption("Try: sbi-kyc-update.in, irctc-refund24.in, chennaibakery.in")

    st.divider()
    st.subheader("Bulk check")
    bulk = st.text_area("One domain per line", height=120)
    up = st.file_uploader("...or upload a .txt / .csv file (one domain per line, up to 1000)", type=["txt", "csv"])
    if st.button("Check all"):
        lines = bulk.splitlines() + (up.getvalue().decode("utf-8", "ignore").splitlines() if up else [])
        names = [x.split(",")[0].strip() for x in lines if x.strip()][:1000]
        if names:
            with st.spinner(f"Scoring {len(names)} domains..."):
                st.session_state["bulk"] = pd.DataFrame([score_domain(d) for d in names]).sort_values("score", ascending=False)
    if "bulk" in st.session_state:
        out = st.session_state["bulk"]
        st.dataframe(out, hide_index=True, use_container_width=True)
        st.download_button("Download CSV", out.to_csv(index=False).encode(), "domain_scores.csv", "text/csv")

# ---------------- Guide ----------------
with tab3:
    st.subheader("What can you do in Domain Guard?")
    st.caption("Each card shows what a feature does and where to find it.")
    feats = [
        ("🚨 Alert queue", "Dashboard tab", "New .IN domains ranked by risk score. Start from the top: the highest score is the most suspicious.", "#FB7185"),
        ("🔍 Alert detail", "Dashboard tab, right side", "Pick a domain to see why it was flagged, a plain-language AI summary and its score ring.", "#22D3EE"),
        ("✅ True / False buttons", "Dashboard tab, right side", "Tell the tool if an alert was right or wrong. This feeds the Analyst precision number.", "#34D399"),
        ("📝 Draft abuse report", "Dashboard tab, right side", "One click drafts a report for a risky domain. Edit it, then download it.", "#A78BFA"),
        ("🧪 Check a domain", "Check a domain tab", "Type any domain to get a score, a checklist of signals and optional live DNS and age checks.", "#FBBF24"),
        ("📦 Bulk check", "Check a domain tab, bottom", "Paste many domains and download all the scores as a CSV file.", "#22D3EE"),
    ]
    cols = st.columns(3)
    for i, (t, where, d, c) in enumerate(feats):
        cols[i % 3].markdown(f'<div class="step" style="--c:{c};margin-bottom:14px"><b>{t}</b><br>'
                             f'<span style="color:{c}">{where}</span><br><span>{d}</span></div>', unsafe_allow_html=True)

    st.subheader("What do the reasons mean?")
    st.markdown("""
- **Uses urgency keyword(s):** words like kyc, login, refund that scammers use to rush people.
- **Looks like the brand 'x':** the name is very close to a known brand (a lookalike).
- **Extra subdomain levels:** extra parts before the main name, like `abc.def.example.com`. Phishing pages often sit on free hosting such as pages.dev or workers.dev.
- **Unusually long name:** very long names are common in auto-generated phishing pages.
- **Digits mixed into the name:** random numbers inside the name.
- **Random-looking characters:** the letters look auto-generated, not like a real word.
- **Uses punycode:** special lookalike characters (xn--).

A flag means "matches phishing patterns", not "is phishing". Normal people also use free hosting, so the analyst checks.
""")

    st.subheader("How to read a score")
    st.markdown("""
- **80 to 100 (High):** matches common phishing patterns. Review first.
- **50 to 79 (Medium):** suspicious. Worth a manual look.
- **Below 50 (Low):** no strong warning signs. This does **not** guarantee the domain is safe.

The tool only **suggests**. The analyst decides. Nothing is blocked automatically.
""")

    with st.expander("For the mentor: how the model works (optional)"):
        steps = [("1. Collect", "New .IN domains (from certificate logs or a registry list)", "#22D3EE"),
                 ("2. Features", "Turn each name into numbers: length, digits, keywords, brand similarity", "#A78BFA"),
                 ("3. Model", "Gradient Boosting gives a probability of phishing", "#FBBF24"),
                 ("4. Explain", "Show the reasons: which signals pushed the score up", "#FB7185"),
                 ("5. Analyst decides", "Marks True or False. Nothing is blocked automatically", "#34D399")]
        cols = st.columns(5)
        for col, (t, d, c) in zip(cols, steps):
            col.markdown(f'<div class="step" style="--c:{c}"><b>{t}</b><br><span>{d}</span></div>', unsafe_allow_html=True)
        st.markdown("""
**Algorithm: Gradient Boosting.** Many small decision trees, each one fixing the mistakes of the one before.
Together they give a probability, and probability × 100 is the risk score.

**GenAI:** a local model (Ollama) rewrites the model's facts as plain sentences. It does not decide the score.
""")
        meaning = {"length": "Number of characters", "digit_count": "How many digits", "digit_ratio": "Share of digits",
                   "hyphen_count": "Number of hyphens", "subdomain_count": "Extra subdomain levels",
                   "entropy": "How random the letters look", "keyword_hits": "Words like kyc, login, refund",
                   "contains_brand": "Contains a known brand name", "brand_similarity": "How close to a known brand",
                   "exact_brand": "Is exactly a brand name (official)", "has_punycode": "Uses xn-- lookalike encoding"}
        imp = pd.Series(MODEL.feature_importances_, index=FEATURES).sort_values(ascending=False)
        st.dataframe(pd.DataFrame({"Feature": imp.index, "Meaning": [meaning[f] for f in imp.index],
                                   "Importance": imp.round(3).values}), hide_index=True, use_container_width=True)
        st.bar_chart(imp, color="#22D3EE")
        st.warning("Demo data is synthetic, so these numbers are not real accuracy. A score is a signal, not proof.")