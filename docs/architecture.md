# LinkShield AI — Architecture Notes

**Tagline:** Scan Before You Click.

## 1. High-Level Flow

```text
Incoming SMS / WhatsApp Notification (Android) or WhatsApp Web Link (Chrome Extension)
        │
        ▼ (URL extracted locally — link is NEVER opened on user's device)
POST /scan { url, message_text?, language }
        │
        ├──► Layer 1: Lexical URL & Brand Lookalike Analysis (url_features.py)
        ├──► Layer 2: Domain Intelligence — DNS, TLS Cert, WHOIS, Safe Redirects (domain_intel.py)
        ├──► Layer 3: Threat Database — Local SQLite + Optional Google Safe Browsing (threat_db.py)
        ├──► Layer 4: Message NLP — TF-IDF + Logistic Regression (English & Hinglish) (message_nlp.py)
        └──► Layer 5: ML URL Classifier + Isolation Forest Anomaly Score (ml_scorer.py)
        │
        ▼
Weighted Risk Engine (risk_engine.py)
        │
        ▼
{ verdict: "scam" | "suspicious" | "no_known_threat" | "could_not_check",
  risk_score, reasons[], recommended_action }
        │
        ▼
Elder-Friendly Warning Card (Red / Amber / Green / Grey, >=20sp, Read Aloud TTS, Non-clickable URL)
```

## 2. Security & Privacy Boundaries
1. **Zero Client-Side Execution**: Neither the Android app nor the Chrome extension ever fetches, renders, or navigates to candidate URLs during inspection.
2. **Server-Side Safety Guards (`backend/app/security.py`)**:
   - Rejects dangerous non-HTTP schemes (`javascript:`, `data:`, `file:`, `vbscript:`) and whitespace/control characters.
   - Blocks private, loopback, link-local, and reserved IPs (`127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `::1`) to prevent SSRF.
   - Redirect inspection (optional) uses `HEAD` with `follow_redirects=False`, max 3 hops, 0.8s timeout, zero cookies, and no JavaScript execution.
3. **Query & Token Stripping**: Before any third-party lookup (Google Safe Browsing, DNS, WHOIS) or local Android history storage, query parameters, fragments, and embedded credentials are stripped.
4. **No Message Persistence**: `message_text` is evaluated in memory and never written to SQLite, Room, or structured logs. Logs record only a short SHA-256 hash of the hostname, verdict, risk score, and latency.

## 3. Latency Budget (< 3 Seconds)
- Local layers (Lexical URL features, ML RandomForest/IsolationForest, Message NLP) run in < 150 ms.
- Network layers (DNS, TLS cert, WHOIS, Safe Browsing, redirects) run concurrently via `asyncio.gather` under `SCAN_TOTAL_TIMEOUT_SECONDS=2.5` and `DOMAIN_INTEL_TIMEOUT_SECONDS=1.5`.
- When network checks fail or time out without strong local scam indicators, the engine returns `could_not_check` instead of falsely reporting `no_known_threat`.
