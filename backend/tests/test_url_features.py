"""Tests for Layer 1: lexical URL features and brand impersonation."""

from __future__ import annotations

from pathlib import Path

from app.security import normalize_and_validate_url
from app.services.url_features import analyze_url_features, load_brand_catalog

BRANDS_PATH = Path(__file__).resolve().parents[1] / "app" / "data" / "brand_domains.json"


def test_official_brand_domain_not_flagged() -> None:
    brands = load_brand_catalog(BRANDS_PATH)
    parsed = normalize_and_validate_url("https://www.hdfcbank.com/personal/pay")
    res = analyze_url_features(parsed, brands)
    assert res.score < 0.15
    assert res.details["is_official_brand"] == 1.0
    assert res.reasons == []


def test_typosquat_and_homoglyph_brand_detected() -> None:
    brands = load_brand_catalog(BRANDS_PATH)
    for fake in ("https://hdfcbnak-kyc.xyz/login", "https://paypa1.com/verify", "https://hdfcbnak.com"):
        parsed = normalize_and_validate_url(fake)
        res = analyze_url_features(parsed, brands)
        assert res.score >= 0.35
        assert any("HDFC" in r or "PayPal" in r or "fake copy" in r for r in res.reasons)


def test_ip_at_shortener_and_punycode_signals() -> None:
    brands = load_brand_catalog(BRANDS_PATH)

    ip_res = analyze_url_features(normalize_and_validate_url("http://198.51.100.42/sbi/login"), brands)
    assert ip_res.score >= 0.65

    at_res = analyze_url_features(
        normalize_and_validate_url("https://onlinesbi.sbi@evil-verify.tk/kyc"), brands
    )
    assert at_res.score >= 0.70

    short_res = analyze_url_features(normalize_and_validate_url("https://bit.ly/3xFakeKyc"), brands)
    assert short_res.details["is_shortener"] == 1.0
    assert short_res.score >= 0.25

    puny_res = analyze_url_features(normalize_and_validate_url("https://xn--sb-7ja.com/login"), brands)
    assert puny_res.details["has_punycode"] == 1.0
    assert puny_res.score >= 0.35
