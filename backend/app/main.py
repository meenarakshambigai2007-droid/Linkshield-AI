"""LinkShield AI FastAPI application entry point."""

from __future__ import annotations

import asyncio
import time
import uuid
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import Depends, FastAPI, HTTPException, Request, status

from app.config import Settings, get_settings
from app.logging_config import configure_logging, hash_identifier
from app.models import HealthResponse, LayerResult, ReportRequest, ReportResponse, ScanRequest, ScanResponse
from app.security import SlidingWindowRateLimiter, normalize_and_validate_url
from app.services.domain_intel import analyze_domain_intel
from app.services.feedback import save_anonymised_report
from app.services.message_nlp import MessageNLPAnalyzer, build_default_nlp_analyzer
from app.services.ml_scorer import MLURLScorer
from app.services.risk_engine import combine_risk
from app.services.threat_db import analyze_threat_db, ensure_blocklist_db
from app.services.url_features import analyze_url_features, load_brand_catalog

logger = configure_logging()


def _init_app_state(app: FastAPI, settings: Settings) -> None:
    """Initialize models, blocklist DB, brand catalog, and rate limiter on app.state."""
    ensure_blocklist_db(settings.blocklist_db_path)
    app.state.settings = settings
    app.state.brands = load_brand_catalog(settings.brand_domains_path)
    app.state.nlp = build_default_nlp_analyzer(settings.nlp_model_path)
    app.state.ml_scorer = MLURLScorer(settings.url_model_path, settings.anomaly_model_path)
    app.state.rate_limiter = SlidingWindowRateLimiter(
        max_requests=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Load local threat DB and ML artifacts at startup."""
    _init_app_state(app, get_settings())
    yield


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Application factory supporting custom Settings for testing."""
    app = FastAPI(
        title="LinkShield AI",
        description="Real-time scam & phishing link analysis engine (Scan Before You Click).",
        version="0.1.0",
        lifespan=lifespan,
    )
    if custom_settings is not None:
        _init_app_state(app, custom_settings)

    def _enforce_rate_limit(request: Request) -> None:
        limiter: SlidingWindowRateLimiter = request.app.state.rate_limiter
        client_host = request.client.host if request.client else "unknown"
        if not limiter.allow(client_host):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many scan requests. Please wait a moment and try again.",
            )

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    async def health(request: Request) -> HealthResponse:
        settings: Settings = request.app.state.settings
        nlp: MessageNLPAnalyzer = request.app.state.nlp
        ml_scorer: MLURLScorer = request.app.state.ml_scorer
        return HealthResponse(
            status="ok",
            version="0.1.0",
            models_loaded={
                "message_nlp_saved_artifact": nlp.using_saved_artifact,
                "url_ml_classifier": ml_scorer.is_ready,
                "domain_anomaly_detector": ml_scorer.anomaly_ready,
            },
            blocklist_ready=settings.blocklist_db_path.exists(),
        )

    @app.post(
        "/scan",
        response_model=ScanResponse,
        dependencies=[Depends(_enforce_rate_limit)],
        tags=["scan"],
    )
    async def scan_link(payload: ScanRequest, request: Request) -> ScanResponse:
        """Analyze a URL and optional message text without storing personal data."""
        start = time.perf_counter()
        request_id = uuid.uuid4().hex[:10]
        settings: Settings = request.app.state.settings

        try:
            parsed = normalize_and_validate_url(payload.url)
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from exc

        # Run fast local layers immediately
        url_res = analyze_url_features(parsed, request.app.state.brands)
        nlp_res = request.app.state.nlp.analyze(payload.message_text)
        ml_res = request.app.state.ml_scorer.score(parsed)

        # Run async network/DB checks concurrently within overall latency budget
        async def _safe_domain() -> LayerResult:
            try:
                return await asyncio.wait_for(
                    analyze_domain_intel(parsed, settings),
                    timeout=settings.scan_total_timeout_seconds,
                )
            except Exception:
                return LayerResult(layer="domain_intel", score=0.0, reasons=[], available=False)

        async def _safe_threat() -> LayerResult:
            try:
                return await asyncio.wait_for(
                    analyze_threat_db(parsed, settings),
                    timeout=settings.scan_total_timeout_seconds,
                )
            except Exception:
                return LayerResult(layer="threat_db", score=0.0, reasons=[], available=False)

        domain_res, threat_res = await asyncio.gather(_safe_domain(), _safe_threat())

        response = combine_risk(
            url_res=url_res,
            domain_res=domain_res,
            threat_res=threat_res,
            nlp_res=nlp_res,
            ml_res=ml_res,
            language=payload.language,
        )

        elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        logger.info(
            "scan_completed",
            extra={
                "safe_extra": {
                    "request_id": request_id,
                    "host_hash": hash_identifier(parsed.host),
                    "verdict": response.verdict.value,
                    "risk_score": response.risk_score,
                    "latency_ms": elapsed_ms,
                }
            },
        )
        return response

    @app.post(
        "/report",
        response_model=ReportResponse,
        dependencies=[Depends(_enforce_rate_limit)],
        tags=["feedback"],
    )
    async def report_scam(payload: ReportRequest, request: Request) -> ReportResponse:
        """Accept anonymised feedback (sanitized domain only, no message text)."""
        settings: Settings = request.app.state.settings
        try:
            save_anonymised_report(settings.blocklist_db_path, payload)
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from exc

        logger.info(
            "anonymised_report_received",
            extra={
                "safe_extra": {
                    "verdict_seen": payload.verdict_seen.value,
                    "user_label": payload.user_label,
                }
            },
        )
        return ReportResponse(
            accepted=True,
            message="Thank you. Your anonymised report helps protect others.",
        )

    return app


app = create_app()
