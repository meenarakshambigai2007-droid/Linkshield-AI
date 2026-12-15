"""Layer 1: Lexical and brand-impersonation URL feature analysis."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from app.models import LayerResult
from app.security import ParsedURL, is_host_literal_ip

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "rb.gy",
        "is.gd",
        "cutt.ly",
        "shorturl.at",
        "ow.ly",
        "buff.ly",
        "rebrand.ly",
        "tiny.cc",
        "v.gd",
        "short.io",
        "bl.ink",
        "s.id",
    }
)

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "click",
        "work",
        "buzz",
        "rest",
        "icu",
        "vip",
        "loan",
        "win",
        "cam",
        "monster",
        "cfd",
        "sbs",
    }
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset({"club", "online", "site", "shop", "info", "live", "pw", "cc"})

SENSITIVE_KEYWORDS: frozenset[str] = frozenset(
    {
        "bank",
        "banking",
        "upi",
        "kyc",
        "verify",
        "verification",
        "secure",
        "login",
        "signin",
        "update",
        "blocked",
        "suspend",
        "suspended",
        "refund",
        "prize",
        "reward",
        "lottery",
        "claim",
        "customs",
        "parcel",
        "delivery",
        "courier",
        "otp",
        "pan",
        "aadhaar",
        "wallet",
        "account",
    }
)

_COMMON_MULTI_PART_SUFFIXES = (
    ".co.in",
    ".org.in",
    ".gov.in",
    ".nic.in",
    ".ac.in",
    ".co.uk",
    ".org.uk",
    ".com.au",
    ".co.jp",
)

_HOMOGLYPH_SUBS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyph_ascii(text: str) -> str:
    return text.lower().translate(_HOMOGLYPH_SUBS).replace("rn", "m").replace("vv", "w")


def _has_non_ascii_or_mixed_script(host: str) -> bool:
    return any(ord(ch) > 127 for ch in host)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def get_registrable_domain(host: str) -> str:
    """Approximate eTLD+1 registrable domain without requiring an external PSL download."""
    if is_host_literal_ip(host):
        return host
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    for suffix in _COMMON_MULTI_PART_SUFFIXES:
        if host.endswith(suffix) and len(parts) >= 3:
            return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def load_brand_catalog(path: Path) -> list[dict[str, Any]]:
    """Load official brand domains and keywords from JSON."""
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data.get("brands", [])


def extract_numeric_url_features(parsed: ParsedURL) -> dict[str, float]:
    """Extract deterministic numeric URL features shared with Phase 2 ML models."""
    host = parsed.host
    path_and_query = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
    parts = [p for p in host.split(".") if p]
    tld = parts[-1] if parts else ""
    reg_domain = get_registrable_domain(host)
    reg_label = reg_domain.split(".")[0] if reg_domain else ""
    subdomain_count = max(0, len(parts) - len(reg_domain.split(".")))

    all_tokens = set(_TOKEN_SPLIT_RE.split(f"{host}{parsed.path}".lower())) - {""}
    keyword_hits = len(all_tokens & SENSITIVE_KEYWORDS)
    digits_in_host = sum(ch.isdigit() for ch in host)

    return {
        "url_length": float(len(parsed.normalized)),
        "host_length": float(len(host)),
        "path_length": float(len(parsed.path)),
        "query_length": float(len(parsed.query)),
        "dot_count": float(host.count(".")),
        "subdomain_count": float(subdomain_count),
        "hyphen_count_host": float(host.count("-")),
        "hyphen_count_path": float(parsed.path.count("-")),
        "digit_ratio_host": digits_in_host / max(1, len(host)),
        "is_ip_host": 1.0 if is_host_literal_ip(host) else 0.0,
        "has_https": 1.0 if parsed.scheme == "https" else 0.0,
        "has_at_symbol": 1.0 if (parsed.has_userinfo or "@" in parsed.raw) else 0.0,
        "is_shortener": 1.0 if reg_domain in URL_SHORTENERS or host in URL_SHORTENERS else 0.0,
        "has_punycode": 1.0 if ("xn--" in host or _has_non_ascii_or_mixed_script(host)) else 0.0,
        "is_high_risk_tld": 1.0 if tld in HIGH_RISK_TLDS else 0.0,
        "is_suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "sensitive_keyword_count": float(keyword_hits),
        "has_non_standard_port": 1.0 if parsed.port not in (None, 80, 443) else 0.0,
        "host_entropy": _shannon_entropy(reg_label),
        "path_slash_count": float(path_and_query.count("/")),
    }


def _match_brand_impersonation(
    parsed: ParsedURL, brands: list[dict[str, Any]]
) -> tuple[bool, str | None, str | None]:
    """Return (is_official_brand, impersonated_brand_name, match_type)."""
    host = parsed.host
    reg_domain = get_registrable_domain(host)

    for brand in brands:
        official_domains = [d.lower() for d in brand.get("domains", [])]
        if any(host == d or host.endswith(f".{d}") for d in official_domains):
            return True, brand["name"], None

    host_tokens = set(_TOKEN_SPLIT_RE.split(host)) - {""}
    path_tokens = set(_TOKEN_SPLIT_RE.split(parsed.path.lower())) - {""}
    reg_label = reg_domain.split(".")[0] if "." in reg_domain else reg_domain
    norm_reg_label = _normalize_homoglyph_ascii(reg_label)

    for brand in brands:
        keywords = [k.lower() for k in brand.get("keywords", [])]
        # Keyword in domain/subdomain/path on a non-official domain
        for kw in keywords:
            if kw in host_tokens or (len(kw) >= 4 and kw in reg_label) or kw in path_tokens:
                return False, brand["name"], "keyword"

        # Typosquat / homoglyph check against official primary label
        for official in brand.get("domains", []):
            off_label = official.lower().split(".")[0]
            if len(off_label) < 4:
                continue
            if norm_reg_label == off_label and reg_domain != official.lower():
                return False, brand["name"], "homoglyph"
            dist = _levenshtein(reg_label, off_label)
            max_dist = 1 if len(off_label) <= 5 else 2
            if 1 <= dist <= max_dist:
                return False, brand["name"], "typosquat"

    return False, None, None


def analyze_url_features(parsed: ParsedURL, brands: list[dict[str, Any]]) -> LayerResult:
    """Score lexical URL risk signals and brand lookalike tricks."""
    feats = extract_numeric_url_features(parsed)
    score = 0.0
    reasons: list[str] = []

    is_official, impersonated_brand, match_type = _match_brand_impersonation(parsed, brands)

    if feats["is_ip_host"] == 1.0:
        score += 0.45
        reasons.append("The link uses raw numbers instead of a real website name.")

    if feats["has_at_symbol"] == 1.0:
        score += 0.40
        reasons.append("The link uses an '@' trick to hide the real destination website.")

    if feats["has_punycode"] == 1.0:
        score += 0.35
        reasons.append("The website address uses disguised characters to look like another site.")

    if feats["is_shortener"] == 1.0:
        score += 0.25
        reasons.append("This is a shortened link that hides where it really goes.")

    if impersonated_brand and not is_official:
        if match_type in {"homoglyph", "typosquat"}:
            score += 0.50
            reasons.append(
                f"This looks like a fake copy of {impersonated_brand}'s website."
            )
        else:
            score += 0.35
            reasons.append(
                f"This link mentions {impersonated_brand}, but it is not their official website."
            )

    if feats["is_high_risk_tld"] == 1.0:
        score += 0.25
        reasons.append("The website ending is commonly used by scam sites.")
    elif feats["is_suspicious_tld"] == 1.0:
        score += 0.12

    if not is_official and feats["sensitive_keyword_count"] >= 1:
        kw_boost = min(0.30, 0.15 * feats["sensitive_keyword_count"])
        score += kw_boost
        reasons.append("The web address uses words like bank, KYC, verify, or prize to lure clicks.")

    if feats["subdomain_count"] >= 3:
        score += 0.18
        reasons.append("The web address has many extra parts before the main name, which is unusual.")

    if feats["hyphen_count_host"] >= 2 and not is_official:
        score += 0.15
        reasons.append("The website name uses multiple dashes, which is common in fake links.")

    if feats["url_length"] > 100:
        score += 0.12
        reasons.append("The link is unusually long.")

    if feats["has_non_standard_port"] == 1.0:
        score += 0.20
        reasons.append("The link connects to an unusual port number.")

    if feats["has_https"] == 0.0 and not is_official and feats["is_shortener"] == 0.0:
        score += 0.06

    if is_official and score == 0.0:
        feats["is_official_brand"] = 1.0
    else:
        feats["is_official_brand"] = 1.0 if is_official else 0.0

    return LayerResult(
        layer="url_features",
        score=min(1.0, round(score, 3)),
        reasons=reasons,
        available=True,
        details=feats,
    )
