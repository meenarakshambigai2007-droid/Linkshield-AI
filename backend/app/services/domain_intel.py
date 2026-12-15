"""Layer 2: Domain intelligence (DNS, TLS certificate, WHOIS age, safe redirects)."""

from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl
from typing import Any

import dns.resolver
import httpx
import whois

from app.config import Settings
from app.models import LayerResult
from app.security import ParsedURL, is_host_literal_ip, is_public_ip_safe, normalize_and_validate_url
from app.services.url_features import get_registrable_domain


async def _resolve_dns(host: str, timeout: float) -> tuple[list[str], bool]:
    """Resolve A/AAAA records asynchronously within timeout."""
    if is_host_literal_ip(host):
        return [host], True

    def _query() -> list[str]:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = timeout
        resolver.timeout = timeout
        ips: list[str] = []
        for rtype in ("A", "AAAA"):
            try:
                answers = resolver.resolve(host, rtype)
                for rdata in answers:
                    ips.append(rdata.to_text())
            except Exception:
                continue
        return ips

    try:
        ips = await asyncio.wait_for(asyncio.to_thread(_query), timeout=timeout)
        return ips, len(ips) > 0
    except Exception:
        return [], False


async def _inspect_ssl(host: str, timeout: float) -> dict[str, Any]:
    """Fetch TLS certificate metadata without sending HTTP requests or cookies."""
    def _fetch() -> dict[str, Any]:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                not_before = cert.get("notBefore")
                not_after = cert.get("notAfter")
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                return {
                    "valid": True,
                    "issuer": issuer.get("organizationName", issuer.get("commonName", "unknown")),
                    "not_before": not_before,
                    "not_after": not_after,
                }

    try:
        return await asyncio.wait_for(asyncio.to_thread(_fetch), timeout=timeout)
    except ssl.SSLCertVerificationError:
        return {"valid": False, "error": "invalid_cert"}
    except Exception:
        return {"valid": None, "error": "unreachable"}


async def _lookup_whois_age_days(domain: str, timeout: float) -> int | None:
    """Return domain age in days using WHOIS, or None if unavailable."""
    def _query() -> int | None:
        record = whois.whois(domain)
        creation = record.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if not isinstance(creation, dt.datetime):
            return None
        if creation.tzinfo is not None:
            creation = creation.astimezone(dt.timezone.utc).replace(tzinfo=None)
        delta = dt.datetime.utcnow() - creation
        return max(0, delta.days)

    try:
        return await asyncio.wait_for(asyncio.to_thread(_query), timeout=timeout)
    except Exception:
        return None


async def _safe_check_redirects(
    parsed: ParsedURL,
    max_hops: int,
    timeout: float,
) -> dict[str, Any]:
    """Follow HTTP redirects server-side with zero cookies, no JS, and SSRF IP blocking."""
    current = parsed
    visited_hosts = [current.host]
    hops = 0

    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout,
        cookies=None,
        headers={"User-Agent": "LinkShieldAI-SafetyInspector/1.0"},
    ) as client:
        for _ in range(max_hops):
            ips, resolved = await _resolve_dns(current.host, timeout=timeout)
            if not resolved or not all(is_public_ip_safe(ip) for ip in ips):
                return {"hops": hops, "hosts": visited_hosts, "blocked_ssrf": True}

            try:
                resp = await client.head(current.sanitized_for_lookup)
            except Exception:
                break

            if resp.status_code not in {301, 302, 303, 307, 308}:
                break
            location = resp.headers.get("location")
            if not location:
                break

            try:
                next_parsed = normalize_and_validate_url(location)
            except ValueError:
                break

            hops += 1
            visited_hosts.append(next_parsed.host)
            current = next_parsed

    return {
        "hops": hops,
        "hosts": visited_hosts,
        "final_host": current.host,
        "cross_domain": get_registrable_domain(current.host) != get_registrable_domain(parsed.host),
        "blocked_ssrf": False,
    }


async def analyze_domain_intel(parsed: ParsedURL, settings: Settings) -> LayerResult:
    """Gather DNS, SSL, WHOIS age, and safe redirect intelligence within strict timeouts."""
    timeout = settings.domain_intel_timeout_seconds
    reg_domain = get_registrable_domain(parsed.host)

    ips, dns_ok = await _resolve_dns(parsed.host, timeout=timeout)
    if not dns_ok:
        return LayerResult(
            layer="domain_intel",
            score=0.0,
            reasons=[],
            available=False,
            details={"dns_resolved": False, "ips": []},
        )

    if not all(is_public_ip_safe(ip) for ip in ips):
        return LayerResult(
            layer="domain_intel",
            score=0.5,
            reasons=["This link points to a private or local network address."],
            available=True,
            details={"dns_resolved": True, "private_ip_blocked": True},
        )

    ssl_task = _inspect_ssl(parsed.host, timeout=timeout)
    whois_task = (
        _lookup_whois_age_days(reg_domain, timeout=timeout)
        if not is_host_literal_ip(parsed.host)
        else asyncio.sleep(0, result=None)
    )
    redirect_task = (
        _safe_check_redirects(parsed, settings.max_redirect_hops, settings.redirect_timeout_seconds)
        if settings.enable_redirect_check
        else asyncio.sleep(0, result=None)
    )

    ssl_info, age_days, redirect_info = await asyncio.gather(ssl_task, whois_task, redirect_task)

    score = 0.0
    reasons: list[str] = []

    if age_days is not None:
        if age_days < 30:
            score += 0.50
            reasons.append("This website was created very recently, which is common for scams.")
        elif age_days < 180:
            score += 0.20
            reasons.append("This website is relatively new.")

    if ssl_info.get("valid") is False:
        score += 0.35
        reasons.append("This website's security certificate could not be verified.")

    if redirect_info and redirect_info.get("cross_domain"):
        score += 0.25
        reasons.append("This link quietly sends you to a different website.")

    return LayerResult(
        layer="domain_intel",
        score=min(1.0, round(score, 3)),
        reasons=reasons,
        available=True,
        details={
            "dns_resolved": True,
            "ips_count": len(ips),
            "domain_age_days": age_days,
            "ssl": ssl_info,
            "redirects": redirect_info,
        },
    )
