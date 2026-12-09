"""Score every domain in data/new_domains.txt -> data/scored.csv (the dashboard reads this)."""
import os
import random
from datetime import datetime, timedelta

import pandas as pd

from scoring import score_domain

random.seed(3)
domains = [d.strip() for d in open("data/new_domains.txt") if d.strip()]
rows = []
for d in domains:
    r = score_domain(d)
    # Demo timestamps. In the real system this is the time the domain was first seen in CT logs.
    r["seen_at"] = (datetime.now() - timedelta(hours=random.randint(0, 24 * 7))).strftime("%Y-%m-%d %H:%M")
    rows.append(r)
df = pd.DataFrame(rows).sort_values("score", ascending=False)
if os.path.exists("data/holdout_labels.csv"):   # test sample: we know which ones are really phishing
    df = df.merge(pd.read_csv("data/holdout_labels.csv"), on="domain", how="left")
df.to_csv("data/scored.csv", index=False)
print(df.tier.value_counts().to_string())
print(df.head(5).to_string(index=False))