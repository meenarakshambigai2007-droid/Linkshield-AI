"""Evaluate saved ML and NLP models and generate a Markdown evaluation report."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import joblib
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

ML_ROOT = Path(__file__).resolve().parent
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

from datasets.build_nlp_dataset import OUTPUT_CSV as NLP_DATASET_CSV  # noqa: E402
from datasets.fetch_datasets import OUTPUT_CSV as URL_DATASET_CSV  # noqa: E402
from train_nlp_model import NLP_MODEL_PATH  # noqa: E402
from train_url_model import ANOMALY_MODEL_PATH, URL_MODEL_PATH, load_time_aware_split  # noqa: E402

REPORT_PATH = ML_ROOT / "reports" / "evaluation_report.md"


def generate_report() -> dict[str, dict[str, float]]:
    """Evaluate URL classifier, Isolation Forest, and NLP classifier on held-out splits."""
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)

    url_bundle = joblib.load(URL_MODEL_PATH)
    url_model = url_bundle["model"]
    url_model_name = url_bundle["model_name"]

    _, X_test, _, y_test = load_time_aware_split(URL_DATASET_CSV)
    url_probs = url_model.predict_proba(X_test)[:, 1]
    url_preds = (url_probs >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_test, url_preds, labels=[0, 1]).ravel()
    url_precision = float(precision_score(y_test, url_preds, zero_division=0))
    url_recall = float(recall_score(y_test, url_preds, zero_division=0))
    url_f1 = float(f1_score(y_test, url_preds, zero_division=0))
    url_fpr = float(fp / max(1, fp + tn))
    url_auc = float(roc_auc_score(y_test, url_probs))

    # Isolation Forest anomaly rate on benign vs phishing held-out samples
    anom_bundle = joblib.load(ANOMALY_MODEL_PATH)
    anom_model = anom_bundle["model"]
    anom_preds = anom_model.predict(X_test)  # -1 = anomaly, 1 = normal
    benign_anom_rate = float((anom_preds[y_test == 0] == -1).mean())
    scam_anom_rate = float((anom_preds[y_test == 1] == -1).mean())

    # NLP evaluation
    nlp_pipeline = joblib.load(NLP_MODEL_PATH)
    with NLP_DATASET_CSV.open("r", encoding="utf-8") as fh:
        nlp_rows = list(csv.DictReader(fh))
    texts = [r["text"] for r in nlp_rows]
    labels = [int(r["label"]) for r in nlp_rows]
    _, nlp_X_test, _, nlp_y_test = train_test_split(
        texts, labels, test_size=0.20, stratify=labels, random_state=42
    )
    nlp_preds = nlp_pipeline.predict(nlp_X_test)
    n_tn, n_fp, n_fn, n_tp = confusion_matrix(nlp_y_test, nlp_preds, labels=[0, 1]).ravel()
    nlp_precision = float(precision_score(nlp_y_test, nlp_preds, zero_division=0))
    nlp_recall = float(recall_score(nlp_y_test, nlp_preds, zero_division=0))
    nlp_f1 = float(f1_score(nlp_y_test, nlp_preds, zero_division=0))
    nlp_fpr = float(n_fp / max(1, n_fp + n_tn))

    report = f"""# LinkShield AI — ML Evaluation Report

## 1. URL Phishing Classifier (`{url_model_name}`)
- **Split strategy**: Time-aware 80% train / 20% newest held-out test (`n_test = {len(y_test)}`)
- **Precision**: {url_precision:.4f}
- **Recall**: {url_recall:.4f} (Target: >= 0.9000)
- **F1 Score**: {url_f1:.4f}
- **False Positive Rate (FPR)**: {url_fpr:.4f} (Target: < 0.0300)
- **ROC-AUC**: {url_auc:.4f}

### URL Confusion Matrix
| Actual \\ Predicted | Benign (0) | Phishing (1) |
| --- | ---: | ---: |
| **Benign (0)** | {tn} | {fp} |
| **Phishing (1)** | {fn} | {tp} |

## 2. Isolation Forest Domain Anomaly Detector
- **Benign flagged as unusual**: {benign_anom_rate:.4f}
- **Phishing flagged as unusual**: {scam_anom_rate:.4f}

## 3. Message NLP Classifier (`TF-IDF + LogisticRegression`, English & Hinglish)
- **Split strategy**: Stratified 80% train / 20% held-out test (`n_test = {len(nlp_y_test)}`)
- **Precision**: {nlp_precision:.4f}
- **Recall**: {nlp_recall:.4f}
- **F1 Score**: {nlp_f1:.4f}
- **False Positive Rate (FPR)**: {nlp_fpr:.4f}

### NLP Confusion Matrix
| Actual \\ Predicted | Benign (0) | Scam (1) |
| --- | ---: | ---: |
| **Benign (0)** | {n_tn} | {n_fp} |
| **Scam (1)** | {n_fn} | {n_tp} |
"""
    REPORT_PATH.write_text(report, encoding="utf-8")
    print(report)
    return {
        "url": {
            "precision": url_precision,
            "recall": url_recall,
            "f1": url_f1,
            "fpr": url_fpr,
            "auc": url_auc,
        },
        "nlp": {
            "precision": nlp_precision,
            "recall": nlp_recall,
            "f1": nlp_f1,
            "fpr": nlp_fpr,
        },
    }


if __name__ == "__main__":
    results = generate_report()
    assert results["url"]["recall"] >= 0.90, "URL recall below 90% target!"
    assert results["url"]["fpr"] < 0.03, "URL FPR exceeds 3% target!"
