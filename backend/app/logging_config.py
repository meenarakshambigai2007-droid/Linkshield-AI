"""Privacy-safe structured logging without personal data or message contents."""

from __future__ import annotations

import hashlib
import json
import logging
import sys
from typing import Any


def hash_identifier(value: str) -> str:
    """Return a short non-reversible SHA-256 prefix for correlation in logs."""
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:12]


class PrivacySafeFormatter(logging.Formatter):
    """Formats log records as single-line JSON without PII fields."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "safe_extra", None)
        if isinstance(extra, dict):
            payload.update(extra)
        return json.dumps(payload, ensure_ascii=True)


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure root LinkShield logger with privacy-safe JSON formatting."""
    logger = logging.getLogger("linkshield")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(PrivacySafeFormatter())
        logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger
