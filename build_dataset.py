"""Build data/train.csv (domain, label). label 1 = phishing, 0 = normal.

REAL DATA (use this for the internship):
  data/raw/tranco.csv      -> columns: rank,domain   (good domains, label 0)
  data/raw/phishing.txt    -> one URL or domain per line (OpenPhish etc., label 1)
DEMO DATA: if those files are missing, a synthetic demo set is generated
so you can run the whole pipeline today. Demo results are NOT real results.
"""
import os
import random

import pandas as pd

from features import BRANDS, KEYWORDS, clean

random.seed(7)
WORDS = ["chennai", "madurai", "kovai", "bakery", "tech", "college", "hospital", "travels",
         "textiles", "school", "foods", "mart", "studio", "clinic", "motors", "farms",
         "events", "books", "infra", "labs", "sweets", "garments", "academy", "traders"]
TLDS = [".in", ".co.in", ".ac.in", ".org.in"]


def good_domain():
    name = random.choice(WORDS) + random.choice(["", "-"]) * (random.random() < 0.15) + random.choice(WORDS)
    if random.random() < 0.08:
        name += str(random.randint(1, 99))
    return name + random.choice(TLDS)


def typo(b):
    i = random.randrange(len(b))
    return random.choice([b[:i] + b[i] + b[i:], b[:i] + b[i + 1:], b[:i] + "0" + b[i + 1:]])


def bad_domain():
    b, k = random.choice(BRANDS), random.choice(KEYWORDS)
    r = random.random()
    if r < 0.30:
        name = f"{b}-{k}" + (f"-{random.randint(10, 9999)}" if random.random() < .5 else "")
    elif r < 0.50:
        name = f"{k}-{b}{random.randint(1, 99)}"
    elif r < 0.65:
        name = typo(b) + random.choice(["", "-" + k])
    elif r < 0.75:
        return "xn--" + b + "-" + k + random.choice(TLDS)
    elif r < 0.90:
        name = "-".join(random.sample(KEYWORDS, 3)) + str(random.randint(100, 999))
    else:
        name = random.choice(WORDS) + random.choice(WORDS)   # looks plain: hard cases
    return name + random.choice(TLDS)


def demo_set():
    good = {good_domain() for _ in range(3000)} | {b + ".co.in" for b in BRANDS}
    bad = {bad_domain() for _ in range(1000)}
    return pd.DataFrame([(d, 0) for d in good] + [(d, 1) for d in bad], columns=["domain", "label"])


def real_set():
    # Good: Tranco top 100k. Keep .in domains first (our target), fill the rest with other sites.
    tr = pd.read_csv("data/raw/tranco.csv", names=["rank", "domain"]).head(100000)
    tr["domain"] = tr["domain"].astype(str).map(clean)
    # Bad: phishing feed. Drop raw IP addresses and duplicates.
    with open("data/raw/phishing.txt") as f:
        bad = pd.Series([clean(x) for x in f if x.strip()]).drop_duplicates()
    bad = bad[bad.str.contains(r"\.") & ~bad.str.fullmatch(r"[\d.]+")]
    # Keep good about 4x the bad (like the demo set) so the model sees both kinds.
    want = max(len(bad) * 4, 500)
    in_good = tr[tr.domain.str.endswith(".in")].domain.drop_duplicates()
    other = tr[~tr.domain.str.endswith(".in")].domain.drop_duplicates()
    n_in = min(len(in_good), want // 2)
    good = pd.concat([in_good.sample(n_in, random_state=1),
                      other.sample(min(len(other), want - n_in), random_state=1)])
    bad = bad[~bad.isin(set(good))]            # a domain cannot be both good and bad
    print(f"good: {len(good)} (of which .in: {n_in}) | bad: {len(bad)}")
    return pd.concat([pd.DataFrame({"domain": good, "label": 0}),
                      pd.DataFrame({"domain": bad, "label": 1})], ignore_index=True)


if __name__ == "__main__":
    real = os.path.exists("data/raw/tranco.csv") and os.path.exists("data/raw/phishing.txt")
    df = (real_set() if real else demo_set()).drop_duplicates("domain").sample(frac=1, random_state=1)
    if real:
        # Hold out 15% of each class. The model never trains on these; the dashboard shows them.
        hold = df.groupby("label", group_keys=False).sample(frac=0.15, random_state=2)
        df = df.drop(hold.index)
        hold = hold.sample(frac=1, random_state=3)
        open("data/new_domains.txt", "w").write("\n".join(hold.domain))
        hold[["domain", "label"]].to_csv("data/holdout_labels.csv", index=False)
        print(f"held out {len(hold)} domains for the dashboard (not used for training); answers in data/holdout_labels.csv")
    else:
        new = [good_domain() for _ in range(160)] + [bad_domain() for _ in range(40)]
        random.shuffle(new)
        open("data/new_domains.txt", "w").write("\n".join(new))
        if os.path.exists("data/holdout_labels.csv"):
            os.remove("data/holdout_labels.csv")
        print("wrote data/new_domains.txt (FAKE demo domains)")
    df.to_csv("data/train.csv", index=False)
    print(("REAL" if real else "DEMO"), "dataset:", len(df), "rows;", int(df.label.sum()), "bad")