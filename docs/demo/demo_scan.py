"""Demo script running all sample scam/safe/unreachable messages through LinkShield AI.

Usage:
    python docs/demo/demo_scan.py              # Runs offline against local FastAPI app
    python docs/demo/demo_scan.py --live http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_FILE = Path(__file__).resolve().parent / "sample_messages.json"


def run_offline(samples: list[dict]) -> None:
    sys.path.insert(0, str(REPO_ROOT / "backend"))
    from fastapi.testclient import TestClient  # noqa: WPS433
    from app.main import app  # noqa: WPS433

    with TestClient(app) as client:
        for item in samples:
            resp = client.post(
                "/scan",
                json={"url": item["url"], "message_text": item["message_text"]},
            )
            _print_result(item["label"], item["url"], resp.json())


def run_live(samples: list[dict], base_url: str) -> None:
    import httpx  # noqa: WPS433

    base = base_url.rstrip("/")
    with httpx.Client(timeout=5.0) as client:
        for item in samples:
            resp = client.post(
                f"{base}/scan",
                json={"url": item["url"], "message_text": item["message_text"]},
            )
            resp.raise_for_status()
            _print_result(item["label"], item["url"], resp.json())


def _print_result(label: str, url: str, result: dict) -> None:
    print("=" * 72)
    print(f"Case   : {label}")
    print(f"URL    : {url}")
    print(f"Verdict: {result['verdict'].upper()} (score={result['risk_score']})")
    for reason in result.get("reasons", []):
        print(f"  - {reason}")
    print(f"Action : {result['recommended_action']}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run LinkShield AI demo cases.")
    parser.add_argument("--live", help="Base URL of running backend, e.g. http://127.0.0.1:8000")
    args = parser.parse_args()

    with SAMPLE_FILE.open("r", encoding="utf-8") as fh:
        samples = json.load(fh)

    if args.live:
        run_live(samples, args.live)
    else:
        run_offline(samples)


if __name__ == "__main__":
    main()
