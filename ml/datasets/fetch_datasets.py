"""Dataset preparation script for URL phishing vs. benign classification.

Supports:
- --online: Fetches public OpenPhish feed + Tranco top-1M benign domains (when network is available)
  and augments with realistic Indian banking/UPI/courier lookalike URL patterns.
- --offline: Generates a deterministic, time-ordered, safe synthetic/public-pattern dataset
  for reproducible training and CI verification.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import random
import zipfile
from pathlib import Path

import httpx

RAW_DIR = Path(__file__).resolve().parent / "raw"
OUTPUT_CSV = RAW_DIR / "url_dataset.csv"

_BENIGN_DOMAINS = [
    "google.com",
    "wikipedia.org",
    "youtube.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.in",
    "flipkart.com",
    "hdfcbank.com",
    "icicibank.com",
    "onlinesbi.sbi",
    "axisbank.com",
    "kotak.com",
    "paytm.com",
    "phonepe.com",
    "npci.org.in",
    "uidai.gov.in",
    "incometax.gov.in",
    "indiapost.gov.in",
    "irctc.co.in",
    "bbc.com",
    "reuters.com",
    "nytimes.com",
    "thehindu.com",
    "ndtv.com",
    "whatsapp.com",
    "linkedin.com",
    "stackoverflow.com",
    "python.org",
    "mozilla.org",
    "cloudflare.com",
    "zoom.us",
    "adobe.com",
    "netflix.com",
    "spotify.com",
    "paypal.com",
    "delhivery.com",
    "bluedart.com",
    "fedex.com",
    "dhl.com",
]

_BENIGN_PATHS = [
    "/",
    "/about",
    "/help/faq",
    "/news/2026/update",
    "/news/india/rbi-issues-new-bank-kyc-guidelines-for-senior-citizens-2026",
    "/products/list?category=electronics&sort=popular",
    "/dp/B09XYZ1234?ref=share_link&tag=demo",
    "/support/contact-us",
    "/en-us/docs/security-guide",
    "/personal/accounts/savings-deposit-rates",
    "/watch?v=demo123456&t=42s",
    "/search?q=weather+today+mumbai",
    "/articles/science-daily-space-mission-report",
    "/track/status?order_id=987654321",
    "/blog/how-to-spot-fake-lottery-messages-and-stay-safe",
]

_SCAM_BRANDS = [
    "sbi",
    "onlinesbi",
    "hdfc",
    "hdfcbank",
    "icici",
    "axisbank",
    "paytm",
    "phonepe",
    "upi",
    "kyc",
    "indiapost",
    "aadhaar",
    "incometax",
    "epfo",
    "amazon",
    "flipkart",
    "delhivery",
    "bluedart",
    "whatsapp",
    "paypal",
]

_SCAM_ACTIONS = [
    "verify",
    "kyc-update",
    "blocked-account",
    "urgent-login",
    "claim-prize",
    "customs-fee",
    "refund-now",
    "pan-link",
    "otp-confirm",
    "wallet-restore",
    "secure-signin",
    "reward-bonus",
]

_SCAM_TLDS = ["xyz", "tk", "ml", "top", "click", "icu", "buzz", "vip", "info", "online", "com", "co"]


def _generate_synthetic_urls(n_benign: int = 1200, n_scam: int = 1200, seed: int = 42) -> list[dict]:
    rng = random.Random(seed)
    base_time = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    records: list[dict] = []

    for i in range(n_benign):
        dom = rng.choice(_BENIGN_DOMAINS)
        sub = rng.choice(["", "www.", "docs.", "help.", "news.", "pay."])
        # avoid www.www or pay.google.com duplication issues gracefully
        host = f"{sub}{dom}" if not dom.startswith("www.") else dom
        path = rng.choice(_BENIGN_PATHS)
        scheme = "https" if rng.random() > 0.04 else "http"
        ts = base_time + dt.timedelta(hours=i)
        records.append(
            {
                "url": f"{scheme}://{host}{path}",
                "label": 0,
                "source": "tranco_benign_pattern",
                "collected_at": ts.isoformat(),
            }
        )

    for i in range(n_scam):
        brand = rng.choice(_SCAM_BRANDS)
        action = rng.choice(_SCAM_ACTIONS)
        tld = rng.choice(_SCAM_TLDS)
        pattern = i % 6

        if pattern == 0:
            # Hyphenated brand-impersonation domain
            url = f"http://{brand}-{action}-{rng.randint(10, 999)}.{tld}/login/verify?id={rng.randint(1000,9999)}"
        elif pattern == 1:
            # Deep subdomain mimicry
            url = f"https://{brand}.kyc.secure-{action}.{tld}/auth/otp"
        elif pattern == 2:
            # IP-based phishing URL
            ip = f"{rng.choice([198, 203, 45, 91])}.{rng.randint(10, 240)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
            url = f"http://{ip}/{brand}/{action}/index.html"
        elif pattern == 3:
            # '@' credential/host deception
            url = f"https://{brand}.com@{action}-portal.{tld}/verify"
        elif pattern == 4:
            # Punycode / homoglyph lookalike
            homoglyph = brand.replace("o", "0").replace("i", "1").replace("a", "4")
            prefix = "xn--" if rng.random() > 0.5 else ""
            url = f"http://{prefix}{homoglyph}-support.{tld}/update/{action}"
        else:
            # URL shortener + phishing path or long noisy query
            shortener = rng.choice(["bit.ly", "tinyurl.com", "rb.gy", "cutt.ly"])
            url = f"https://{shortener}/{brand}-{action}-{rng.randint(100,999)}"

        ts = base_time + dt.timedelta(hours=i, minutes=30)
        records.append(
            {
                "url": url,
                "label": 1,
                "source": "synthetic_phish_pattern",
                "collected_at": ts.isoformat(),
            }
        )

    records.sort(key=lambda r: r["collected_at"])
    return records


def _fetch_online_feeds(limit_each: int = 1000) -> list[dict]:
    records: list[dict] = []
    now_base = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=limit_each)

    try:
        with httpx.Client(timeout=15.0) as client:
            # OpenPhish community feed
            phish_resp = client.get("https://openphish.com/feed.txt")
            if phish_resp.status_code == 200:
                lines = [ln.strip() for ln in phish_resp.text.splitlines() if ln.strip().startswith("http")]
                for idx, url in enumerate(lines[:limit_each]):
                    records.append(
                        {
                            "url": url,
                            "label": 1,
                            "source": "openphish",
                            "collected_at": (now_base + dt.timedelta(minutes=idx)).isoformat(),
                        }
                    )

            # Tranco top list
            tranco_resp = client.get("https://tranco-list.eu/top-1m.csv.zip", follow_redirects=True)
            if tranco_resp.status_code == 200:
                with zipfile.ZipFile(io.BytesIO(tranco_resp.content)) as zf:
                    csv_name = zf.namelist()[0]
                    with zf.open(csv_name) as fh:
                        reader = csv.reader(io.TextIOWrapper(fh, encoding="utf-8"))
                        for idx, row in enumerate(reader):
                            if idx >= limit_each:
                                break
                            if len(row) >= 2:
                                records.append(
                                    {
                                        "url": f"https://www.{row[1].strip()}/",
                                        "label": 0,
                                        "source": "tranco",
                                        "collected_at": (now_base + dt.timedelta(minutes=idx)).isoformat(),
                                    }
                                )
    except Exception as exc:
        print(f"[fetch_datasets] Online feed fetch skipped/partial ({exc}).")

    return records


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare URL dataset for LinkShield AI ML training.")
    parser.add_argument("--online", action="store_true", help="Attempt to fetch OpenPhish + Tranco feeds.")
    parser.add_argument("--offline", action="store_true", help="Generate offline reproducible dataset only.")
    args = parser.parse_args()

    RAW_DIR.mkdir(parents=True, exist_ok=True)
    records = _generate_synthetic_urls()

    if args.online and not args.offline:
        online_records = _fetch_online_feeds()
        if online_records:
            records.extend(online_records)
            records.sort(key=lambda r: r["collected_at"])
            print(f"Added {len(online_records)} records from public online feeds.")

    with OUTPUT_CSV.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["url", "label", "source", "collected_at"])
        writer.writeheader()
        writer.writerows(records)

    print(f"Wrote {len(records)} URL rows to {OUTPUT_CSV}")


if __name__ == "__main__":
    main()
