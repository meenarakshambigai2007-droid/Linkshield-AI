"""Tests for Layer 3: local SQLite blocklist and Google Safe Browsing client."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.config import Settings
from app.security import normalize_and_validate_url
from app.services import threat_db


@pytest.mark.asyncio
async def test_local_blocklist_detects_seeded_scam(tmp_path: Path) -> None:
    db_path = tmp_path / "blocklist.db"
    threat_db.ensure_blocklist_db(db_path)
    settings = Settings(blocklist_db_path=db_path, google_safe_browsing_api_key="")

    parsed = normalize_and_validate_url("https://sbi-kyc-blocked-demo.test/login?otp=1234")
    res = await threat_db.analyze_threat_db(parsed, settings)
    assert res.hard_scam is True
    assert res.score == 1.0


@pytest.mark.asyncio
async def test_safe_browsing_strips_query_params(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "blocklist.db"
    threat_db.ensure_blocklist_db(db_path)
    settings = Settings(blocklist_db_path=db_path, google_safe_browsing_api_key="test-key")

    captured_urls: list[str] = []

    async def fake_gsb(sanitized_url: str, api_key: str, timeout: float = 1.2):
        captured_urls.append(sanitized_url)
        return True, "SOCIAL_ENGINEERING", True

    monkeypatch.setattr(threat_db, "_lookup_google_safe_browsing", fake_gsb)
    parsed = normalize_and_validate_url("https://evil-site.example/pay?token=secret999&otp=1111")
    res = await threat_db.analyze_threat_db(parsed, settings)

    assert captured_urls == ["https://evil-site.example/pay"]
    assert res.hard_scam is True
    assert res.details["gsb_hit"] is True
