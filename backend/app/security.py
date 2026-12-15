"""URL validation, privacy sanitisation, SSRF protection, and rate limiting."""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from urllib.parse import urlparse, urlunparse

_DISALLOWED_SCHEMES = {"javascript", "data", "vbscript", "file", "about", "blob"}
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SENSITIVE_QUERY_KEYS = {
    "token",
    "auth",
    "otp",
    "code",
    "session",
    "sid",
    "key",
    "password",
    "pass",
    "secret",
    "access_token",
    "refresh_token",
    "utm_source",
}


@dataclass(frozen=True)
class ParsedURL:
    """Validated and normalised URL components."""

    raw: str
    normalized: str
    sanitized_for_lookup: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    has_userinfo: bool


def normalize_and_validate_url(raw_url: str) -> ParsedURL:
    """Validate an incoming URL string and return normalised components.

    Raises ValueError if the input is malformed, uses an unsafe scheme,
    or lacks a valid host.
    """
    cleaned = raw_url.strip()
    if not cleaned or _CONTROL_CHAR_RE.search(cleaned):
        raise ValueError("Invalid URL characters.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL must not contain whitespace.")

    # Reject dangerous non-web schemes explicitly before prepending http://
    if ":" in cleaned.split("/")[0]:
        candidate_scheme = cleaned.split(":", 1)[0].lower()
        if candidate_scheme in _DISALLOWED_SCHEMES:
            raise ValueError(f"Unsupported URL scheme: {candidate_scheme}")
        if "://" not in cleaned and not candidate_scheme.isdigit():
            # e.g. 'mailto:foo@bar' or 'tel:123'
            if candidate_scheme not in {"http", "https"}:
                raise ValueError(f"Unsupported URL scheme: {candidate_scheme}")

    with_scheme = cleaned if "://" in cleaned else f"http://{cleaned}"
    parsed = urlparse(with_scheme)

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {scheme}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or len(host) > 253:
        raise ValueError("URL is missing a valid host name.")

    # Must look like a domain (has a dot) or a valid IP literal
    if "." not in host:
        try:
            ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError("Host must be a valid domain name or IP address.") from exc

    has_userinfo = bool(parsed.username or parsed.password)

    # Rebuild sanitized URL without userinfo, query strings, or fragments
    netloc_clean = f"[{host}]" if ":" in host else host
    if parsed.port:
        netloc_clean = f"{netloc_clean}:{parsed.port}"
    sanitized = urlunparse((scheme, netloc_clean, parsed.path or "/", "", "", ""))

    return ParsedURL(
        raw=raw_url,
        normalized=with_scheme,
        sanitized_for_lookup=sanitized,
        scheme=scheme,
        host=host,
        port=parsed.port,
        path=parsed.path or "",
        query=parsed.query or "",
        has_userinfo=has_userinfo,
    )


def strip_sensitive_url_parts(raw_url: str) -> str:
    """Strip query strings, fragments, and embedded credentials before external lookups."""
    parsed = normalize_and_validate_url(raw_url)
    return parsed.sanitized_for_lookup


def is_public_ip_safe(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def is_host_literal_ip(host: str) -> bool:
    """Return True if host is an IPv4 or IPv6 literal."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client_key: str, now: float | None = None) -> bool:
        """Return True if the request is allowed within the rate limit."""
        current = now if now is not None else time.monotonic()
        cutoff = current - self.window_seconds
        with self._lock:
            bucket = self._buckets[client_key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(current)
            return True
