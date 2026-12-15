"""Train TF-IDF + Logistic Regression scam message NLP model (English & Hinglish)."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ML_ROOT = Path(__file__).resolve().parent
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

from datasets.build_nlp_dataset import OUTPUT_CSV as NLP_DATASET_CSV  # noqa: E402
from datasets.build_nlp_dataset import main as build_nlp_dataset  # noqa: E402

ARTIFACTS_DIR = ML_ROOT / "artifacts"
NLP_MODEL_PATH = ARTIFACTS_DIR / "message_nlp.joblib"


def train_and_save() -> dict[str, float]:
    """Train TF-IDF + Logistic Regression pipeline and persist to joblib."""
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    if not NLP_DATASET_CSV.exists():
        build_nlp_dataset()

    with NLP_DATASET_CSV.open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    texts = [r["text"] for r in rows]
    labels = [int(r["label"]) for r in rows]

    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.20, stratify=labels, random_state=42
    )

    pipeline = Pipeline(
        [
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, sublinear_tf=True, min_df=2)),
            ("clf", LogisticRegression(C=2.0, max_iter=500, random_state=42)),
        ]
    )
    pipeline.fit(X_train, y_train)
    preds = pipeline.predict(X_test)
    tn, fp, fn, tp = confusion_matrix(y_test, preds, labels=[0, 1]).ravel()
    recall = float(tp / max(1, tp + fn))
    fpr = float(fp / max(1, fp + tn))

    print(classification_report(y_test, preds, digits=4))
    joblib.dump(pipeline, NLP_MODEL_PATH)
    print(f"Saved Message NLP pipeline to {NLP_MODEL_PATH}")
    return {"recall": recall, "fpr": fpr}


if __name__ == "__main__":
    train_and_save()
