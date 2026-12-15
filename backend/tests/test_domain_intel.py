"""Tests for Layer 2: domain intelligence with mocked network calls."""

from __future__ import annotations

import pytest

from app.config import Settings
from app.security import normalize_and_validate_url
from app.services import domain_intel


@pytest.mark.asyncio
async def test_domain_intel_unavailable_when_dns_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_dns(host: str, timeout: float) -> tuple[list[str], bool]:
        return [], False

    monkeypatch.setattr(domain_intel, "_resolve_dns", fake_dns)
    parsed = normalize_and_validate_url("https://nonexistent-domain-xyz.example")
    res = await domain_intel.analyze_domain_intel(parsed, Settings())
    assert res.available is False
    assert res.score == 0.0


@pytest.mark.asyncio
async def test_domain_intel_flags_newly_created_domain_and_bad_ssl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_dns(host: str, timeout: float) -> tuple[list[str], bool]:
        return ["93.184.216.34"], True

    async def fake_ssl(host: str, timeout: float) -> dict:
        return {"valid": False, "error": "invalid_cert"}

    async def fake_whois(domain: str, timeout: float) -> int:
        return 5

    async def fake_redirects(parsed, max_hops: int, timeout: float) -> dict:
        return {"hops": 1, "cross_domain": True, "blocked_ssrf": False}

    monkeypatch.setattr(domain_intel, "_resolve_dns", fake_dns)
    monkeypatch.setattr(domain_intel, "_inspect_ssl", fake_ssl)
    monkeypatch.setattr(domain_intel, "_lookup_whois_age_days", fake_whois)
    monkeypatch.setattr(domain_intel, "_safe_check_redirects", fake_redirects)

    parsed = normalize_and_validate_url("https://example-bank-verify.com")
    res = await domain_intel.analyze_domain_intel(parsed, Settings())
    assert res.available is True
    assert res.score >= 0.85
    assert len(res.reasons) >= 2


@pytest.mark.asyncio
async def test_domain_intel_blocks_private_dns_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_dns(host: str, timeout: float) -> tuple[list[str], bool]:
        return ["127.0.0.1"], True

    monkeypatch.setattr(domain_intel, "_resolve_dns", fake_dns)
    parsed = normalize_and_validate_url("https://internal-test.example")
    res = await domain_intel.analyze_domain_intel(parsed, Settings())
    assert res.available is True
    assert res.details.get("private_ip_blocked") is True
    assert res.score >= 0.5
