
"""Train Domain Guard model and print evaluation metrics."""

import os
import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)
from sklearn.model_selection import train_test_split

from features import FEATURES, extract


# =====================================================
# 1. CONFIGURATION
# =====================================================

DATA_PATH = "data/train.csv"
MODEL_PATH = "models/model.joblib"


# =====================================================
# 2. LOAD DATASET
# =====================================================

df = pd.read_csv(DATA_PATH)

print("\n========== DOMAIN GUARD TRAINING ==========\n")

print("Original rows:", len(df))

if "domain" not in df.columns or "label" not in df.columns:
    raise ValueError(
        "train.csv must contain domain and label columns."
    )

df = df.dropna(subset=["domain", "label"]).copy()

df["domain"] = df["domain"].astype(str).str.strip()
df["label"] = pd.to_numeric(df["label"], errors="coerce")

df = df.dropna(subset=["label"])
df["label"] = df["label"].astype(int)

if not set(df["label"].unique()).issubset({0, 1}):
    raise ValueError("Labels must be 0 or 1.")

if df["label"].nunique() != 2:
    raise ValueError("Dataset must contain both classes.")

print("\nClass distribution:")
print(df["label"].value_counts().sort_index())


# =====================================================
# 3. FEATURE EXTRACTION
# =====================================================

X = pd.DataFrame(
    [extract(domain) for domain in df["domain"]]
)[FEATURES]

y = df["label"]

print("\nFeatures used:")
for feature in FEATURES:
    print("-", feature)

if "hyphen_count" in FEATURES:
    raise ValueError("Hyphen count must not be used by the model.")


# =====================================================
# 4. TRAIN TEST SPLIT
# =====================================================

Xtr, Xte, ytr, yte = train_test_split(
    X,
    y,
    test_size=0.20,
    stratify=y,
    random_state=42
)


# =====================================================
# 5. TRAIN MODEL
# =====================================================

model = GradientBoostingClassifier(
    n_estimators=40,
    max_depth=2,
    learning_rate=0.05,
    subsample=0.7,
    min_samples_leaf=30,
    random_state=42
)

model.fit(Xtr, ytr)

print("\nModel training completed.")


# =====================================================
# 6. EVALUATION
# =====================================================

probabilities = model.predict_proba(Xte)[:, 1]

predictions = (probabilities >= 0.5).astype(int)

tn, fp, fn, tp = confusion_matrix(
    yte,
    predictions,
    labels=[0, 1]
).ravel()

precision = precision_score(
    yte, predictions, zero_division=0
)

recall = recall_score(
    yte, predictions, zero_division=0
)

accuracy = accuracy_score(yte, predictions)

f1 = f1_score(
    yte, predictions, zero_division=0
)

fpr = fp / max(fp + tn, 1)

print("\n========== MODEL METRICS ==========")

print(f"Accuracy            : {accuracy:.3f}")
print(f"Precision           : {precision:.3f}")
print(f"Recall              : {recall:.3f}")
print(f"F1 Score            : {f1:.3f}")
print(f"False Positive Rate : {fpr:.3%}")

print("\nConfusion Matrix:")
print("True Negatives :", tn)
print("False Positives:", fp)
print("False Negatives:", fn)
print("True Positives :", tp)


# =====================================================
# 7. PRECISION AT TOP 50
# =====================================================

top_count = min(50, len(probabilities))

top_indices = np.argsort(-probabilities)[:top_count]

precision_top = yte.iloc[top_indices].mean()

print(
    f"\nPrecision@Top{top_count}: {precision_top:.3f}"
)


# =====================================================
# 8. FEATURE IMPORTANCE
# =====================================================

print("\n========== FEATURE IMPORTANCE ==========")

for feature, importance in sorted(
    zip(FEATURES, model.feature_importances_),
    key=lambda item: -item[1]
):
    print(f"{feature:20s}: {importance:.4f}")


# =====================================================
# 9. SAVE MODEL
# =====================================================

baseline = Xtr[ytr == 0].median().to_dict()

os.makedirs("models", exist_ok=True)

joblib.dump(
    {
        "model": model,
        "baseline": baseline,
        "features": FEATURES
    },
    MODEL_PATH
)

print("\n========================================")
print("NEW MODEL SAVED SUCCESSFULLY")
print("Path:", MODEL_PATH)
print("Hyphen count excluded from ML features")
print("========================================")
