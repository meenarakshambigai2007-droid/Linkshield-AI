"""Anonymised scam report storage (stores sanitized domain & verdict only, never PII)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from app.models import ReportRequest
from app.security import normalize_and_validate_url
from app.services.url_features import get_registrable_domain


def save_anonymised_report(db_path: Path, report: ReportRequest) -> str:
    """Persist an anonymised user scam report without message text or query strings."""
    parsed = normalize_and_validate_url(report.url)
    domain = get_registrable_domain(parsed.host)

    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                verdict_seen TEXT NOT NULL,
                user_label TEXT NOT NULL,
                reported_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            INSERT INTO user_reports (domain, verdict_seen, user_label)
            VALUES (?, ?, ?)
            """,
            (domain, report.verdict_seen.value, report.user_label),
        )
        conn.commit()
    return domain
