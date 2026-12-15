"""FastAPI endpoint integration tests covering all 4 verdicts, validation, and privacy."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.models import LayerResult, Verdict
from app.services import domain_intel


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    async def mock_domain_intel(parsed, settings):
        if "unreachable-demo" in parsed.host:
            return LayerResult(layer="domain_intel", score=0.0, reasons=[], available=False)
        if "example-bank-verify" in parsed.host or "courier-fee" in parsed.host:
            return LayerResult(
                layer="domain_intel",
                score=0.65,
                reasons=["This website was created very recently, which is common for scams."],
                available=True,
            )
        return LayerResult(layer="domain_intel", score=0.0, reasons=[], available=True)

    monkeypatch.setattr("app.main.analyze_domain_intel", mock_domain_intel)

    settings = Settings(
        blocklist_db_path=tmp_path / "blocklist.db",
        brand_domains_path=Path(__file__).resolve().parents[1] / "app" / "data" / "brand_domains.json",
        url_model_path=tmp_path / "missing_url.joblib",
        anomaly_model_path=tmp_path / "missing_anom.joblib",
        nlp_model_path=tmp_path / "missing_nlp.joblib",
        rate_limit_requests=10,
        rate_limit_window_seconds=60,
    )
    app = create_app(custom_settings=settings)
    return TestClient(app)


def test_default_settings_paths_resolve_to_repo() -> None:
    from app.config import get_settings

    defaults = get_settings()
    assert defaults.brand_domains_path.exists()
    assert defaults.blocklist_db_path.parent.exists()


def test_health_endpoint(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["blocklist_ready"] is True


def test_scan_scam_verdict(client: TestClient) -> None:
    resp = client.post(
        "/scan",
        json={
            "url": "https://example-bank-verify.com/kyc?token=secret123",
            "message_text": "Your bank account will be blocked today! Verify now.",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == Verdict.SCAM.value
    assert data["risk_score"] >= 0.65
    assert len(data["reasons"]) >= 1
    assert "Do not tap" in data["recommended_action"]


def test_scan_suspicious_verdict(client: TestClient) -> None:
    resp = client.post(
        "/scan",
        json={
            "url": "https://bit.ly/check-parcel-today",
            "message_text": "Your delivery requires a small address update.",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] in {Verdict.SUSPICIOUS.value, Verdict.SCAM.value}
    assert data["risk_score"] >= 0.35


def test_scan_no_known_threat_verdict(client: TestClient) -> None:
    resp = client.post(
        "/scan",
        json={
            "url": "https://www.hdfcbank.com",
            "message_text": "Here is the official bank portal we talked about.",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == Verdict.NO_KNOWN_THREAT.value
    assert data["risk_score"] <= 0.25


def test_scan_could_not_check_verdict(client: TestClient) -> None:
    resp = client.post(
        "/scan",
        json={"url": "https://unreachable-demo.example/page"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == Verdict.COULD_NOT_CHECK.value


def test_invalid_url_returns_422(client: TestClient) -> None:
    resp = client.post("/scan", json={"url": "javascript:alert(1)"})
    assert resp.status_code == 422


def test_rate_limiting_returns_429(client: TestClient) -> None:
    for _ in range(10):
        r = client.post("/scan", json={"url": "https://www.hdfcbank.com"})
        assert r.status_code == 200
    blocked = client.post("/scan", json={"url": "https://www.hdfcbank.com"})
    assert blocked.status_code == 429


def test_report_endpoint_accepts_anonymised_feedback(client: TestClient) -> None:
    resp = client.post(
        "/report",
        json={
            "url": "https://fake-prize-claim.xyz/win?token=abc",
            "verdict_seen": "suspicious",
            "user_label": "scam",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["accepted"] is True


def test_logging_excludes_message_text_and_tokens(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    secret_msg = "SECRET_OTP_998877_DO_NOT_LOG"
    with caplog.at_level(logging.INFO, logger="linkshield"):
        resp = client.post(
            "/scan",
            json={
                "url": "https://example-bank-verify.com/login?token=PRIVATE_TOKEN_XYZ",
                "message_text": secret_msg,
            },
        )
    assert resp.status_code == 200
    combined_logs = "\n".join(rec.getMessage() + str(getattr(rec, "safe_extra", "")) for rec in caplog.records)
    assert secret_msg not in combined_logs
    assert "PRIVATE_TOKEN_XYZ" not in combined_logs
