"""Tests for Layer 5: Risk engine verdicts, thresholds, and Hindi localization."""

from __future__ import annotations

from app.models import LayerResult, Verdict
from app.services.risk_engine import combine_risk


def _layer(name: str, score: float, available: bool = True, hard_scam: bool = False, **details):
    reasons = [f"Reason from {name}"] if score >= 0.3 else []
    return LayerResult(
        layer=name,
        score=score,
        reasons=reasons,
        available=available,
        hard_scam=hard_scam,
        details=details,
    )


def test_threat_db_hard_hit_forces_scam() -> None:
    res = combine_risk(
        url_res=_layer("url_features", 0.1),
        domain_res=_layer("domain_intel", 0.0),
        threat_res=LayerResult(
            layer="threat_db",
            score=1.0,
            reasons=["This website is on our list of known scam links."],
            available=True,
            hard_scam=True,
        ),
        nlp_res=_layer("message_nlp", 0.0, available=False),
        ml_res=_layer("ml_url", 0.0, available=False),
    )
    assert res.verdict == Verdict.SCAM
    assert res.risk_score >= 0.9


def test_unreachable_domain_with_low_signals_returns_could_not_check() -> None:
    res = combine_risk(
        url_res=_layer("url_features", 0.05, is_official_brand=0.0),
        domain_res=_layer("domain_intel", 0.0, available=False),
        threat_res=_layer("threat_db", 0.0),
        nlp_res=_layer("message_nlp", 0.0, available=False),
        ml_res=_layer("ml_url", 0.0, available=False),
    )
    assert res.verdict == Verdict.COULD_NOT_CHECK


def test_official_brand_stays_no_known_threat() -> None:
    res = combine_risk(
        url_res=_layer("url_features", 0.0, is_official_brand=1.0),
        domain_res=_layer("domain_intel", 0.0),
        threat_res=_layer("threat_db", 0.0),
        nlp_res=_layer("message_nlp", 0.1),
        ml_res=_layer("ml_url", 0.0, available=False),
    )
    assert res.verdict == Verdict.NO_KNOWN_THREAT
    assert res.risk_score <= 0.15


def test_hindi_output_uses_hindi_action_and_reasons() -> None:
    res = combine_risk(
        url_res=LayerResult(
            layer="url_features",
            score=0.75,
            reasons=["This is a shortened link that hides where it really goes."],
            available=True,
            details={"is_official_brand": 0.0},
        ),
        domain_res=_layer("domain_intel", 0.4),
        threat_res=_layer("threat_db", 0.0),
        nlp_res=LayerResult(
            layer="message_nlp",
            score=0.80,
            reasons=["The message tries to scare or rush you into acting fast."],
            available=True,
        ),
        ml_res=_layer("ml_url", 0.0, available=False),
        language="hi",
    )
    assert res.verdict == Verdict.SCAM
    assert "क्लिक न करें" in res.recommended_action
    assert any("छोटा किया गया लिंक" in r for r in res.reasons)
