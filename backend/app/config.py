"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(REPO_ROOT / ".env")


def _resolve_path(raw: str, default_rel: str) -> Path:
    candidate = Path(raw) if raw else Path(default_rel)
    if candidate.is_absolute():
        return candidate
    return REPO_ROOT / candidate


def _env_bool(key: str, default: bool) -> bool:
    val = os.getenv(key)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for LinkShield AI backend."""

    app_env: str = os.getenv("APP_ENV", "development")
    host: str = os.getenv("HOST", "0.0.0.0")
    port: int = int(os.getenv("PORT", "8000"))

    google_safe_browsing_api_key: str = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()

    rate_limit_requests: int = int(os.getenv("RATE_LIMIT_REQUESTS", "60"))
    rate_limit_window_seconds: int = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))

    scan_total_timeout_seconds: float = float(os.getenv("SCAN_TOTAL_TIMEOUT_SECONDS", "2.5"))
    domain_intel_timeout_seconds: float = float(os.getenv("DOMAIN_INTEL_TIMEOUT_SECONDS", "1.5"))
    enable_redirect_check: bool = _env_bool("ENABLE_REDIRECT_CHECK", True)
    max_redirect_hops: int = int(os.getenv("MAX_REDIRECT_HOPS", "3"))
    redirect_timeout_seconds: float = float(os.getenv("REDIRECT_TIMEOUT_SECONDS", "0.8"))

    blocklist_db_path: Path = _resolve_path(
        os.getenv("BLOCKLIST_DB_PATH", ""), "backend/app/data/blocklist.db"
    )
    brand_domains_path: Path = _resolve_path(
        os.getenv("BRAND_DOMAINS_PATH", ""), "backend/app/data/brand_domains.json"
    )
    url_model_path: Path = _resolve_path(
        os.getenv("URL_MODEL_PATH", ""), "ml/artifacts/url_classifier.joblib"
    )
    anomaly_model_path: Path = _resolve_path(
        os.getenv("ANOMALY_MODEL_PATH", ""), "ml/artifacts/domain_anomaly.joblib"
    )
    nlp_model_path: Path = _resolve_path(
        os.getenv("NLP_MODEL_PATH", ""), "ml/artifacts/message_nlp.joblib"
    )


def get_settings() -> Settings:
    """Return a fresh Settings snapshot from the environment."""
    return Settings()
