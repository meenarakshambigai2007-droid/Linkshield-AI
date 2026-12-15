"""Layer 3: Local SQLite threat blocklist + optional Google Safe Browsing lookup."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Iterable

import httpx

from app.config import Settings
from app.models import LayerResult
from app.security import ParsedURL
from app.services.url_features import get_registrable_domain

# Safe, synthetic or official test-only blocklist entries (never real user data)
DEFAULT_SEED_INDICATORS: tuple[tuple[str, str, str, str], ...] = (
    ("testsafebrowsing.appspot.com", "domain", "google_test_fixture", "malware_test"),
    ("sbi-kyc-blocked-demo.test", "domain", "linkshield_demo", "phishing"),
    ("free-prize-winner-demo.test", "domain", "linkshield_demo", "scam"),
    ("courier-fee-pay-demo.test", "domain", "linkshield_demo", "phishing"),
)


def ensure_blocklist_db(db_path: Path) -> None:
    """Create and seed the local SQLite blocklist database if it does not exist."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS threat_indicators (
                indicator TEXT PRIMARY KEY,
                indicator_type TEXT NOT NULL,
                source TEXT NOT NULL,
                threat_type TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.executemany(
            """
            INSERT OR IGNORE INTO threat_indicators (indicator, indicator_type, source, threat_type)
            VALUES (?, ?, ?, ?)
            """,
            DEFAULT_SEED_INDICATORS,
        )
        conn.commit()


def import_indicators_to_db(
    db_path: Path,
    rows: Iterable[tuple[str, str, str, str]],
) -> int:
    """Bulk-insert (indicator, indicator_type, source, threat_type) rows into SQLite."""
    ensure_blocklist_db(db_path)
    with sqlite3.connect(db_path) as conn:
        cur = conn.executemany(
            """
            INSERT OR IGNORE INTO threat_indicators (indicator, indicator_type, source, threat_type)
            VALUES (?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
        return cur.rowcount


def _lookup_local_blocklist(parsed: ParsedURL, db_path: Path) -> tuple[bool, str | None]:
    if not db_path.exists():
        ensure_blocklist_db(db_path)

    candidates = [
        parsed.sanitized_for_lookup.lower(),
        parsed.host.lower(),
        get_registrable_domain(parsed.host).lower(),
    ]
    with sqlite3.connect(db_path) as conn:
        placeholders = ",".join("?" for _ in candidates)
        row = conn.execute(
            f"SELECT source, threat_type FROM threat_indicators WHERE indicator IN ({placeholders}) LIMIT 1",
            candidates,
        ).fetchone()
    if row:
        return True, f"{row[0]}:{row[1]}"
    return False, None


async def _lookup_google_safe_browsing(
    sanitized_url: str,
    api_key: str,
    timeout: float = 1.2,
) -> tuple[bool, str | None, bool]:
    """Query Google Safe Browsing v4 using ONLY the query-stripped URL."""
    if not api_key:
        return False, None, False

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "linkshield-ai", "clientVersion": "0.1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": sanitized_url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code != 200:
                return False, None, False
            data = resp.json()
            matches = data.get("matches", [])
            if matches:
                return True, matches[0].get("threatType", "SOCIAL_ENGINEERING"), True
            return False, None, True
    except Exception:
        return False, None, False


async def analyze_threat_db(parsed: ParsedURL, settings: Settings) -> LayerResult:
    """Check local blocklist and optional Google Safe Browsing API."""
    local_hit, local_detail = _lookup_local_blocklist(parsed, settings.blocklist_db_path)
    if local_hit:
        return LayerResult(
            layer="threat_db",
            score=1.0,
            reasons=["This website is on our list of known scam links."],
            available=True,
            hard_scam=True,
            details={"local_hit": True, "match": local_detail, "gsb_checked": False},
        )

    gsb_hit, gsb_type, gsb_checked = await _lookup_google_safe_browsing(
        parsed.sanitized_for_lookup,
        settings.google_safe_browsing_api_key,
    )
    if gsb_hit:
        return LayerResult(
            layer="threat_db",
            score=1.0,
            reasons=["Security databases have flagged this website as dangerous."],
            available=True,
            hard_scam=True,
            details={"local_hit": False, "gsb_hit": True, "gsb_type": gsb_type, "gsb_checked": True},
        )

    return LayerResult(
        layer="threat_db",
        score=0.0,
        reasons=[],
        available=True,
        hard_scam=False,
        details={"local_hit": False, "gsb_hit": False, "gsb_checked": gsb_checked},
    )
