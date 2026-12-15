"""Train Random Forest / XGBoost URL phishing classifier and Isolation Forest anomaly detector."""

from __future__ import annotations

import csv
import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

try:
    from xgboost import XGBClassifier

    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

ML_ROOT = Path(__file__).resolve().parent
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

from datasets.fetch_datasets import OUTPUT_CSV as URL_DATASET_CSV  # noqa: E402
from datasets.fetch_datasets import main as build_url_dataset  # noqa: E402
from features.url_extractor import FEATURE_NAMES, build_feature_matrix  # noqa: E402

ARTIFACTS_DIR = ML_ROOT / "artifacts"
URL_MODEL_PATH = ARTIFACTS_DIR / "url_classifier.joblib"
ANOMALY_MODEL_PATH = ARTIFACTS_DIR / "domain_anomaly.joblib"


def load_time_aware_split(csv_path: Path, train_frac: float = 0.8) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Load dataset sorted chronologically and split oldest train_frac vs newest held-out."""
    if not csv_path.exists():
        build_url_dataset()

    with csv_path.open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    rows.sort(key=lambda r: r.get("collected_at", ""))
    urls = [r["url"] for r in rows]
    labels = np.array([int(r["label"]) for r in rows], dtype=int)

    X, valid_idx = build_feature_matrix(urls)
    y = labels[valid_idx]

    split_idx = int(len(y) * train_frac)
    return X[:split_idx], X[split_idx:], y[:split_idx], y[split_idx:]


def _score_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / max(1, fp + tn))
    return {
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "fpr": fpr,
    }


def train_and_save() -> dict[str, Any]:
    """Train candidate URL classifiers + Isolation Forest and persist best bundle."""
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    X_train, X_test, y_train, y_test = load_time_aware_split(URL_DATASET_CSV)

    candidates: list[tuple[str, Any]] = [
        (
            "RandomForestClassifier",
            RandomForestClassifier(
                n_estimators=200,
                max_depth=14,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=42,
                n_jobs=-1,
            ),
        )
    ]
    if HAS_XGBOOST:
        candidates.append(
            (
                "XGBClassifier",
                XGBClassifier(
                    n_estimators=200,
                    max_depth=6,
                    learning_rate=0.08,
                    subsample=0.9,
                    colsample_bytree=0.9,
                    eval_metric="logloss",
                    random_state=42,
                ),
            )
        )

    best_name = ""
    best_model = None
    best_metrics: dict[str, float] = {}
    best_rank = (-1.0, -1.0)

    for name, clf in candidates:
        clf.fit(X_train, y_train)
        preds = clf.predict(X_test)
        metrics = _score_metrics(y_test, preds)
        # Prefer models meeting FPR < 0.03 and Recall >= 0.90, then highest F1
        meets_target = 1.0 if (metrics["recall"] >= 0.90 and metrics["fpr"] < 0.03) else 0.0
        rank = (meets_target, metrics["f1"] - metrics["fpr"])
        print(
            f"[train_url_model] {name}: precision={metrics['precision']:.4f}, "
            f"recall={metrics['recall']:.4f}, f1={metrics['f1']:.4f}, fpr={metrics['fpr']:.4f}"
        )
        if rank > best_rank:
            best_rank = rank
            best_name = name
            best_model = clf
            best_metrics = metrics

    joblib.dump(
        {
            "model": best_model,
            "model_name": best_name,
            "feature_names": FEATURE_NAMES,
            "metrics": best_metrics,
        },
        URL_MODEL_PATH,
    )

    # Train Isolation Forest on benign traffic only to flag anomalous structures
    X_benign_train = X_train[y_train == 0]
    anomaly_model = IsolationForest(
        n_estimators=150,
        contamination=0.03,
        random_state=42,
    )
    anomaly_model.fit(X_benign_train)
    joblib.dump(
        {
            "model": anomaly_model,
            "model_name": "IsolationForest",
            "feature_names": FEATURE_NAMES,
        },
        ANOMALY_MODEL_PATH,
    )
    print(f"Saved {best_name} to {URL_MODEL_PATH}")
    print(f"Saved IsolationForest to {ANOMALY_MODEL_PATH}")
    return {"model_name": best_name, "metrics": best_metrics}


if __name__ == "__main__":
    train_and_save()
