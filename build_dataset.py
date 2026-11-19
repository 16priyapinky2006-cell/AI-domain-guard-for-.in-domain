"""Build data/train.csv (domain, label). label 1 = phishing, 0 = normal.

REAL DATA (use this for the internship):
  data/raw/tranco.csv      -> columns: rank,domain   (good domains, label 0)
  data/raw/phishing.txt    -> one URL or domain per line (PhishTank/OpenPhish, label 1)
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
    tr = pd.read_csv("data/raw/tranco.csv", names=["rank", "domain"]).head(5000)
    good = tr["domain"].map(clean).drop_duplicates()
    with open("data/raw/phishing.txt") as f:
        bad = pd.Series([clean(x) for x in f if x.strip()]).drop_duplicates()
    return pd.concat([pd.DataFrame({"domain": good, "label": 0}),
                      pd.DataFrame({"domain": bad, "label": 1})], ignore_index=True)


if __name__ == "__main__":
    real = os.path.exists("data/raw/tranco.csv") and os.path.exists("data/raw/phishing.txt")
    df = real_set() if real else demo_set()
    df = df.drop_duplicates("domain").sample(frac=1, random_state=1)
    df.to_csv("data/train.csv", index=False)
    print(("REAL" if real else "DEMO"), "dataset:", len(df), "rows;", int(df.label.sum()), "bad")
    # unlabeled "new registrations" for the dashboard demo
    new = [good_domain() for _ in range(160)] + [bad_domain() for _ in range(40)]
    random.shuffle(new)
    open("data/new_domains.txt", "w").write("\n".join(new))
    print("wrote data/new_domains.txt (replace with domains from CT logs / NIXI sample)")