#!/usr/bin/env python3
"""
Train the risk-tier classifier and score regressor (v2).

Reads training_data.csv (from generate_training_data.py) and saves
tier_model.joblib and score_model.joblib next to this file.

Honest note for your presentation: the labels are derived from rules, so
high accuracy shows the model learned the rubric (including how to handle
unknown checks), not that it predicts real-world breaches. Retrain on real
scanned/expert-labeled domains to make it more than that.

Usage:
    python generate_training_data.py
    python train_classifier.py
"""

from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, RandomForestRegressor
from sklearn.metrics import accuracy_score, mean_absolute_error
from sklearn.model_selection import train_test_split

import scoring

HERE = Path(__file__).resolve().parent


def main():
    df = pd.read_csv(HERE / "training_data.csv")
    X = df[scoring.MODEL_FEATURE_KEYS]
    X_tr, X_te, tier_tr, tier_te, score_tr, score_te = train_test_split(
        X, df["risk_tier"], df["score"], test_size=0.2, random_state=42)

    tier_model = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, random_state=42, n_jobs=-1)
    tier_model.fit(X_tr, tier_tr)
    score_model = RandomForestRegressor(n_estimators=200, min_samples_leaf=2, random_state=42, n_jobs=-1)
    score_model.fit(X_tr, score_tr)

    acc = accuracy_score(tier_te, tier_model.predict(X_te))
    mae = mean_absolute_error(score_te, score_model.predict(X_te))
    print(f"Risk tier accuracy (held-out 20%): {acc:.3f}")
    print(f"Score mean absolute error:         {mae:.2f} points")

    print("\nFeature importance (tier model):")
    for name, imp in sorted(zip(scoring.MODEL_FEATURE_KEYS, tier_model.feature_importances_), key=lambda x: -x[1]):
        print(f"  {name:<12} {imp:.3f}")

    joblib.dump(tier_model, HERE / "tier_model.joblib")
    joblib.dump(score_model, HERE / "score_model.joblib")
    print("\nSaved tier_model.joblib and score_model.joblib")


if __name__ == "__main__":
    main()
