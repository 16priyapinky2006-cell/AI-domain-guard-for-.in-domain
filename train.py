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

w = np.where(ytr == 1, (ytr == 0).sum() / (ytr == 1).sum(), 1.0)   # handle imbalance
model = GradientBoostingClassifier(n_estimators=200, max_depth=3, random_state=42)
model.fit(Xtr, ytr, sample_weight=w)

p = model.predict_proba(Xte)[:, 1]
pred = (p >= 0.5).astype(int)
tn, fp, fn, tp = confusion_matrix(yte, pred).ravel()
top = np.argsort(-p)[:50]
print(f"precision        : {precision_score(yte, pred):.3f}")
print(f"recall           : {recall_score(yte, pred):.3f}")
print(f"false positive % : {fp / (fp + tn):.3%}")
print(f"precision@top50  : {yte.iloc[top].mean():.3f}")
for f, imp in sorted(zip(FEATURES, model.feature_importances_), key=lambda t: -t[1])[:6]:
    print(f"  {f:18s}{imp:.3f}")

joblib.dump({"model": model, "baseline": Xtr[ytr == 0].median().to_dict()}, "models/model.joblib")
print("saved models/model.joblib")