"""Phase 2 ML scorer: loads saved joblib URL classifier and Isolation Forest."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.models import LayerResult
from app.security import ParsedURL
from app.services.url_features import extract_numeric_url_features


class MLURLScorer:
    """Wraps trained Random Forest / XGBoost URL classifier and optional Isolation Forest."""

    def __init__(self, url_model_path: Path | None, anomaly_model_path: Path | None = None) -> None:
        self.url_bundle: dict[str, Any] | None = None
        self.anomaly_bundle: dict[str, Any] | None = None
        self._load_models(url_model_path, anomaly_model_path)

    def _load_models(self, url_model_path: Path | None, anomaly_model_path: Path | None) -> None:
        if url_model_path and url_model_path.exists():
            try:
                loaded = joblib.load(url_model_path)
                if isinstance(loaded, dict) and "model" in loaded and "feature_names" in loaded:
                    self.url_bundle = loaded
            except Exception:
                self.url_bundle = None

        if anomaly_model_path and anomaly_model_path.exists():
            try:
                loaded_anom = joblib.load(anomaly_model_path)
                if isinstance(loaded_anom, dict) and "model" in loaded_anom and "feature_names" in loaded_anom:
                    self.anomaly_bundle = loaded_anom
            except Exception:
                self.anomaly_bundle = None

    @property
    def is_ready(self) -> bool:
        """Return True if the supervised URL classifier is loaded."""
        return self.url_bundle is not None

    @property
    def anomaly_ready(self) -> bool:
        """Return True if the Isolation Forest anomaly detector is loaded."""
        return self.anomaly_bundle is not None

    def score(self, parsed: ParsedURL) -> LayerResult:
        """Score a parsed URL using the loaded joblib classifier (if present)."""
        if not self.url_bundle:
            return LayerResult(
                layer="ml_url",
                score=0.0,
                reasons=[],
                available=False,
                details={"model_loaded": False},
            )

        feats = extract_numeric_url_features(parsed)
        feature_names: list[str] = self.url_bundle["feature_names"]
        vector = np.array([[feats.get(name, 0.0) for name in feature_names]], dtype=float)
        phish_prob = float(self.url_bundle["model"].predict_proba(vector)[0][1])

        anomaly_flag = False
        anomaly_score = 0.0
        if self.anomaly_bundle:
            anom_names: list[str] = self.anomaly_bundle["feature_names"]
            anom_vec = np.array([[feats.get(name, 0.0) for name in anom_names]], dtype=float)
            pred = int(self.anomaly_bundle["model"].predict(anom_vec)[0])
            raw_decision = float(self.anomaly_bundle["model"].decision_function(anom_vec)[0])
            anomaly_flag = pred == -1
            # Map decision_function (negative = more anomalous) to [0, 1]
            anomaly_score = float(np.clip(0.5 - raw_decision, 0.0, 1.0))

        reasons: list[str] = []
        if phish_prob >= 0.70:
            reasons.append("Our AI pattern check sees strong signs of a fake link.")
        elif anomaly_flag and phish_prob >= 0.40:
            reasons.append("This web address has an unusual structure compared to normal websites.")

        final_score = phish_prob
        if anomaly_flag:
            final_score = min(1.0, 0.85 * phish_prob + 0.15 * anomaly_score)

        return LayerResult(
            layer="ml_url",
            score=round(final_score, 3),
            reasons=reasons,
            available=True,
            details={
                "model_loaded": True,
                "phishing_probability": round(phish_prob, 3),
                "anomaly_flag": anomaly_flag,
                "anomaly_score": round(anomaly_score, 3),
            },
        )
