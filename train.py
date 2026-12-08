"""Train the risk model and print honest metrics."""
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import precision_score, recall_score, confusion_matrix
from sklearn.model_selection import train_test_split

from features import FEATURES, extract

df = pd.read_csv("data/train.csv")
X = pd.DataFrame([extract(d) for d in df.domain])[FEATURES]
y = df.label
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

# Small, shallow trees + no class weights: the score stays close to a real probability
# (class weights and big models push almost every score to 0 or 100).
model = GradientBoostingClassifier(n_estimators=40, max_depth=2, learning_rate=0.05,
                                   subsample=0.7, min_samples_leaf=30, random_state=42)
model.fit(Xtr, ytr)

p = model.predict_proba(Xte)[:, 1]
pred = (p >= 0.5).astype(int)
tn, fp, fn, tp = confusion_matrix(yte, pred).ravel()
top = np.argsort(-p)[:50]
print(f"precision        : {precision_score(yte, pred):.3f}")
print(f"recall           : {recall_score(yte, pred):.3f}")
print(f"false positive % : {fp / (fp + tn):.3%}")
print(f"precision@top50  : {yte.iloc[top].mean():.3f}")
print(f"score spread     : min {p.min()*100:.0f}, median {np.median(p)*100:.0f}, max {p.max()*100:.0f}")
for f, imp in sorted(zip(FEATURES, model.feature_importances_), key=lambda t: -t[1])[:6]:
    print(f"  {f:18s}{imp:.3f}")

joblib.dump({"model": model, "baseline": Xtr[ytr == 0].median().to_dict()}, "models/model.joblib")
print("saved models/model.joblib")