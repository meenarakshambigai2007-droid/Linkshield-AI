"""Feature extraction parity layer shared between ML training and backend serving."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Iterable

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.security import normalize_and_validate_url  # noqa: E402
from app.services.url_features import extract_numeric_url_features  # noqa: E402

FEATURE_NAMES: list[str] = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "dot_count",
    "subdomain_count",
    "hyphen_count_host",
    "hyphen_count_path",
    "digit_ratio_host",
    "is_ip_host",
    "has_https",
    "has_at_symbol",
    "is_shortener",
    "has_punycode",
    "is_high_risk_tld",
    "is_suspicious_tld",
    "sensitive_keyword_count",
    "has_non_standard_port",
    "host_entropy",
    "path_slash_count",
]


def extract_feature_row(raw_url: str) -> list[float] | None:
    """Return ordered feature vector for a raw URL, or None if URL cannot be parsed."""
    try:
        parsed = normalize_and_validate_url(raw_url)
    except ValueError:
        return None
    feats = extract_numeric_url_features(parsed)
    return [float(feats[name]) for name in FEATURE_NAMES]


def build_feature_matrix(urls: Iterable[str]) -> tuple[np.ndarray, list[int]]:
    """Convert an iterable of URLs into (X, valid_indices)."""
    rows: list[list[float]] = []
    valid_indices: list[int] = []
    for idx, url in enumerate(urls):
        row = extract_feature_row(url)
        if row is not None:
            rows.append(row)
            valid_indices.append(idx)
    if not rows:
        return np.empty((0, len(FEATURE_NAMES)), dtype=float), []
    return np.asarray(rows, dtype=float), valid_indices
