"""Health check of the model on the held-out test sample. Run: python check_values.py"""
import pandas as pd

from features import extract

df = pd.read_csv("data/scored.csv")
if "label" not in df.columns or df.label.isna().all():
    raise SystemExit("No test answers found. Run build_dataset.py, train.py, score_batch.py first.")

P, G = max(int((df.label == 1).sum()), 1), max(int((df.label == 0).sum()), 1)
print(f"Test sample: {len(df)} domains ({P} phishing, {G} normal)\n")


def row(name, flag):
    tp, fp = int((flag & (df.label == 1)).sum()), int((flag & (df.label == 0)).sum())
    prec = f"{tp / (tp + fp):.0%}" if tp + fp else "n/a"
    print(f"{name:34s} caught {tp:>4}/{P} ({tp / P:.0%}) | wrongly flagged {fp:>4}/{G} ({fp / G:.1%}) | precision {prec}")


print("1) Model results")
row("Model, Medium and High (score>=50)", df.score >= 50)
row("Model, High only (score>=80)", df.score >= 80)

# 2) A dumb rule: 'long name or any extra subdomain = phishing'. If the model is not much better
#    than this rule, it has mostly learned that shortcut.
feats = pd.DataFrame([extract(d) for d in df.domain])
print("\n2) Simple rule for comparison (long name or extra subdomain)")
row("Rule: length>=30 or subdomain>=1", (feats.length >= 30) | (feats.subdomain_count >= 1))

print("\n3) Score spread (are all scores stuck at one value?)")
print(pd.cut(df.score, [-1, 10, 30, 50, 70, 80, 90, 100]).value_counts().sort_index().to_string())

df["ending"] = df.domain.map(lambda d: ".".join(d.split(".")[-2:]) if d.count(".") >= 2 else "." + d.split(".")[-1])
print("\n4) Most common endings among flagged domains")
print(df[df.score >= 50].ending.value_counts().head(8).to_string())

print("\n5) Normal sites wrongly flagged (first 10)")
print(df[(df.score >= 50) & (df.label == 0)][["domain", "score", "reasons"]].head(10).to_string(index=False))
print("\n6) Phishing missed (first 10)")
print(df[(df.score < 50) & (df.label == 1)][["domain", "score"]].head(10).to_string(index=False))