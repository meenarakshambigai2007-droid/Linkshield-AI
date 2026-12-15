"""Tests for URL validation, query stripping, SSRF checks, and rate limiting."""

from __future__ import annotations

import pytest

from app.security import (
    SlidingWindowRateLimiter,
    is_public_ip_safe,
    normalize_and_validate_url,
    strip_sensitive_url_parts,
)


def test_normalize_adds_scheme_and_strips_sensitive_parts() -> None:
    parsed = normalize_and_validate_url("https://user:secret@example.com/verify?token=abc123&otp=9999#frag")
    assert parsed.host == "example.com"
    assert parsed.has_userinfo is True
    assert parsed.sanitized_for_lookup == "https://example.com/verify"
    assert "token" not in parsed.sanitized_for_lookup
    assert "secret" not in parsed.sanitized_for_lookup


def test_strip_sensitive_url_parts_removes_query_and_fragment() -> None:
    cleaned = strip_sensitive_url_parts("example-bank.com/kyc?session=xyz&phone=99999#top")
    assert cleaned == "http://example-bank.com/kyc"


@pytest.mark.parametrize(
    "bad_url",
    [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "not a url with spaces",
        "localhost",
        "",
    ],
)
def test_rejects_unsafe_or_malformed_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        normalize_and_validate_url(bad_url)


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("8.8.8.8", True),
        ("1.1.1.1", True),
        ("127.0.0.1", False),
        ("10.0.0.5", False),
        ("192.168.1.10", False),
        ("172.16.0.1", False),
        ("169.254.169.254", False),
        ("::1", False),
        ("not-an-ip", False),
    ],
)
def test_ssrf_public_ip_guard(ip: str, expected: bool) -> None:
    assert is_public_ip_safe(ip) is expected


def test_rate_limiter_enforces_window() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=10)
    assert limiter.allow("client-a", now=100.0) is True
    assert limiter.allow("client-a", now=101.0) is True
    assert limiter.allow("client-a", now=102.0) is False
    assert limiter.allow("client-b", now=102.0) is True
    # After window expires
    assert limiter.allow("client-a", now=111.0) is True
