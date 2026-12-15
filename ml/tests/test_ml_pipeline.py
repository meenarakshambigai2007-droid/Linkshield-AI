"""Tests for Phase 2 ML feature parity, evaluation targets, and backend integration."""

from __future__ import annotations

import sys
from pathlib import Path

ML_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ML_ROOT.parent
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))
if str(REPO_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.security import normalize_and_validate_url  # noqa: E402
from app.services.message_nlp import MessageNLPAnalyzer  # noqa: E402
from app.services.ml_scorer import MLURLScorer  # noqa: E402
from evaluate import generate_report  # noqa: E402
from train_nlp_model import NLP_MODEL_PATH  # noqa: E402
from train_url_model import ANOMALY_MODEL_PATH, URL_MODEL_PATH  # noqa: E402


def test_saved_artifacts_exist_and_meet_targets() -> None:
    assert URL_MODEL_PATH.exists()
    assert ANOMALY_MODEL_PATH.exists()
    assert NLP_MODEL_PATH.exists()

    metrics = generate_report()
    assert metrics["url"]["recall"] >= 0.90
    assert metrics["url"]["fpr"] < 0.03
    assert metrics["nlp"]["recall"] >= 0.90
    assert metrics["nlp"]["fpr"] < 0.03


def test_backend_loads_trained_ml_and_nlp_models() -> None:
    scorer = MLURLScorer(URL_MODEL_PATH, ANOMALY_MODEL_PATH)
    assert scorer.is_ready is True
    assert scorer.anomaly_ready is True

    phish_res = scorer.score(normalize_and_validate_url("http://sbi-kyc-blocked-99.xyz/login/verify"))
    safe_res = scorer.score(normalize_and_validate_url("https://www.hdfcbank.com/"))
    assert phish_res.score > 0.70
    assert safe_res.score < 0.30

    nlp = MessageNLPAnalyzer(model_path=NLP_MODEL_PATH)
    assert nlp.using_saved_artifact is True
    assert nlp.analyze("Aapka SBI khata aaj band ho jayega. Turant KYC update karein.").score >= 0.70
    assert nlp.analyze("Hi Mom, I reached home safely.").score < 0.35
