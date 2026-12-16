"""Email a digest of NEW high-risk domains. Run it after score_batch.py:   python send_alerts.py

No SMTP settings -> dry run: the email is saved in alerts_outbox/ so you can show it without any
password. With SMTP settings (see README) it is really sent. Each domain is alerted only once;
use  python send_alerts.py --all  to send everything again."""
import os
import smtplib
import sqlite3
import ssl
import sys
from datetime import datetime
from email.message import EmailMessage

import pandas as pd

MIN_SCORE = int(os.getenv("ALERT_MIN_SCORE", "80"))
MAX_LISTED = 25
DASHBOARD_URL = os.getenv("DASHBOARD_URL", "http://localhost:8501")


def new_alerts(resend=False):
    df = pd.read_csv("data/scored.csv")
    df = df[df.score >= MIN_SCORE].sort_values("score", ascending=False)
    db = sqlite3.connect("feedback.db")
    db.execute("CREATE TABLE IF NOT EXISTS alerts_sent (domain TEXT PRIMARY KEY, sent_at TEXT)")
    if not resend:
        done = {r[0] for r in db.execute("SELECT domain FROM alerts_sent")}
        df = df[~df.domain.isin(done)]
    return df, db


def build_message(df, sender, to):
    n = len(df)
    lines = [f"Domain Guard found {n} new high-risk domain(s) (score {MIN_SCORE} or above).", ""]
    for r in df.head(MAX_LISTED).itertuples():
        lines += [f"- {r.domain}  (score {r.score})", f"    {r.reasons}"]
    if n > MAX_LISTED:
        lines.append(f"... and {n - MAX_LISTED} more")
    lines += ["", f"Review them here: {DASHBOARD_URL}", "",
              "These are automated risk signals, not proof. A person must review each one "
              "before any action. Nothing has been blocked."]
    msg = EmailMessage()
    msg["Subject"] = f"Domain Guard: {n} new high-risk domain alert(s)"
    msg["From"], msg["To"] = sender, to
    msg.set_content("\n".join(lines))
    return msg


def deliver(msg):
    host = os.getenv("SMTP_HOST")
    if not host:                                   # dry run: no password needed
        os.makedirs("alerts_outbox", exist_ok=True)
        path = os.path.join("alerts_outbox", datetime.now().strftime("alert_%Y%m%d_%H%M%S.txt"))
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"To: {msg['To']}\nSubject: {msg['Subject']}\n\n{msg.get_content()}")
        return f"Dry run (no SMTP settings): email saved to {path}"
    with smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=30) as s:
        s.starttls(context=ssl.create_default_context())
        s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
        s.send_message(msg)
    return f"Email sent through {host}"


def main():
    df, db = new_alerts(resend="--all" in sys.argv)
    if df.empty:
        print("No new high-risk domains. Nothing to send.")
        return
    to = os.getenv("ALERT_TO", "analyst@example.com")
    sender = os.getenv("ALERT_FROM") or os.getenv("SMTP_USER") or "domain-guard@localhost"
    try:
        print(deliver(build_message(df, sender, to)))
    except Exception as e:                         # not marked as sent, so you can retry
        print("Email failed:", type(e).__name__, e)
        return
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    db.executemany("INSERT OR REPLACE INTO alerts_sent VALUES (?, ?)", [(d, now) for d in df.domain])
    db.commit()
    print(f"{len(df)} domain(s) marked as alerted. Use --all to send them again.")


if __name__ == "__main__":
    main()