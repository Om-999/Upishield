# UPIShield — Project Report

## 1. Executive Summary
**UPIShield** is an India-focused static-analysis toolkit designed to help everyday users identify whether a **web link**, a **UPI payment URI / QR code**, or an **Android APK** is likely a scam before they click, pay, or install. Every scan produces a transparent **0–100 risk score**, a **risk level** (`Low risk`, `Suspicious`, or `High risk`), and **plain-language explanations** with zero technical jargon.

Key implemented capabilities:
- **URL Phishing & Lookalike Analyzer** (`URL-01` to `URL-11`)
- **QR Decoder & UPI Payment Analyzer** (`UPI-00` to `UPI-07`)
- **Static-Only Android APK Analyzer** (`APK-01` to `APK-12`) — never executes, installs, or opens APKs
- **FastAPI REST Backend** with CORS support (`api/main.py`)
- **Streamlit Threat Analysis Portal** (`dashboard/app.py`)
- **Chrome Extension (Manifest V3)** (`extension/`)
- **Automated Test Suite** (`99 passed` in `pytest`) & **Evaluation Pipeline** (`eval/evaluate.py`, `eval/urls.csv`)

---

## 2. System Architecture

```mermaid
flowchart LR
    U[User / Browser / Analyst] --> ST[Streamlit Portal<br/>dashboard/app.py]
    U --> EXT[Chrome Extension MV3<br/>extension/]
    EXT -->|POST /analyze/url| API[FastAPI Backend<br/>api/main.py]
    API --> URL[URL Analyzer<br/>engine/url_analyzer.py]
    API --> QR[QR Decoder<br/>engine/qr_decoder.py]
    API --> UPI[UPI Analyzer<br/>engine/upi_analyzer.py]
    API --> APK[APK Analyzer<br/>engine/apk_analyzer.py]
    ST --> URL
    ST --> QR
    ST --> UPI
    ST --> APK
    QR -->|upi://| UPI
    QR -->|http/https| URL
    UPI -->|UPI-06 embedded URL| URL
    URL --> SCORE[Scoring Engine<br/>engine/scoring.py]
    UPI --> SCORE
    APK --> SCORE
    SCORE --> RES[AnalysisResult JSON<br/>engine/models.py]
```

---

## 3. Repository Structure

| Path | Purpose |
|---|---|
| [engine/models.py](file:///d:/Project/upishield/engine/models.py) | Pydantic models: `Finding` and `AnalysisResult` |
| [engine/scoring.py](file:///d:/Project/upishield/engine/scoring.py) | Score summation (capped at 100), risk level thresholds, verdict builder |
| [engine/url_analyzer.py](file:///d:/Project/upishield/engine/url_analyzer.py) | Static URL parsing, redirect resolution, WHOIS age, `URL-01`–`URL-11` |
| [engine/qr_decoder.py](file:///d:/Project/upishield/engine/qr_decoder.py) | OpenCV QR decoding (`cv2.QRCodeDetector`) and payload routing |
| [engine/upi_analyzer.py](file:///d:/Project/upishield/engine/upi_analyzer.py) | UPI URI parser and `UPI-00`–`UPI-07` rules |
| [engine/apk_analyzer.py](file:///d:/Project/upishield/engine/apk_analyzer.py) | Androguard static manifest/cert/permission/DEX inspection (`APK-01`–`APK-12`) |
| [data/brands.json](file:///d:/Project/upishield/data/brands.json) | Official Indian UPI/bank domains, keywords, and Play Store package IDs |
| [data/upi_handles.json](file:///d:/Project/upishield/data/upi_handles.json) | Known Indian UPI PSP handles (`@ybl`, `@oksbi`, `@paytm`, etc.) |
| [data/keywords.json](file:///d:/Project/upishield/data/keywords.json) | Scam/urgency keywords, suspicious TLDs, and URL shorteners |
| [api/main.py](file:///d:/Project/upishield/api/main.py) | FastAPI endpoints (`/health`, `/analyze/url`, `/analyze/upi`, `/analyze/qr`, `/analyze/apk`) |
| [dashboard/app.py](file:///d:/Project/upishield/dashboard/app.py) | 4-tab Streamlit threat portal with SVG risk gauge and scan history |
| [extension/](file:///d:/Project/upishield/extension/manifest.json) | Manifest V3 Chrome extension for one-click active-tab link scanning |
| [eval/evaluate.py](file:///d:/Project/upishield/eval/evaluate.py) | Confusion matrix, precision, recall, F1, accuracy, and VirusTotal comparison |
| [eval/urls.csv](file:///d:/Project/upishield/eval/urls.csv) | 54 labeled URLs (27 benign, 27 phishing/scam) |
| [tests/](file:///d:/Project/upishield/tests/test_scoring.py) | 99 pytest unit & API tests |

---

## 4. Common Data Model & Risk Scoring

Defined in [engine/models.py](file:///d:/Project/upishield/engine/models.py) and [engine/scoring.py](file:///d:/Project/upishield/engine/scoring.py):

- **`Finding`**: `rule_id`, `title`, `severity` (`low` | `medium` | `high`), `points`, `explanation`
- **`AnalysisResult`**: `target_type` (`url` | `upi` | `qr` | `apk`), `target`, `score` (`min(100, sum of points)`), `level`, `findings`, `details`, `summary`
- **Risk Thresholds**:
  - `0–29`: **Low risk**
  - `30–59`: **Suspicious**
  - `60–100`: **High risk**

---

## 5. Detection Rules Reference

### 5.1 URL Analyzer (`URL-01` to `URL-11`)
Network safety constraints: 5s timeout, up to 5 manual redirects, never downloads/executes response bodies.

| ID | Rule | Points |
|---|---|---|
| `URL-01` | Registered domain within Levenshtein distance ≤ 2 of an official brand domain | 35 |
| `URL-02` | Brand keyword in hostname/path on a non-official domain | 25 |
| `URL-03` | Punycode (`xn--`) or non-ASCII IDN homograph | 30 |
| `URL-04` | Known URL shortener (also resolves and analyzes final destination) | 10 |
| `URL-05` | Raw IPv4/IPv6 address used as host | 25 |
| `URL-06` | Suspicious TLD (`.xyz`, `.top`, `.click`, `.icu`, etc.) | 10 |
| `URL-07` | Scam/urgency keywords (`kyc`, `verify`, `refund`, `reward`, `blocked`, etc.) | 10 |
| `URL-08` | Missing HTTPS encryption | 10 |
| `URL-09` | Domain age < 30 days via WHOIS (0-pt info note if lookup fails) | 25 |
| `URL-10` | More than 3 HTTP redirects | 10 |
| `URL-11` | Link points directly to an `.apk` download | 25 |

### 5.2 QR Decoder & UPI Analyzer (`UPI-00` to `UPI-07`)
`qr_decoder.py` decodes QR images with `cv2.QRCodeDetector` (optional `pyzbar` fallback) and routes `upi://` → UPI analyzer, `http(s)://` → URL analyzer, or returns an unknown-payload result (`QR-00`).

| ID | Rule | Points |
|---|---|---|
| `UPI-00` | Always-shown safety reminder: scanning/approving only sends money out | 0 |
| `UPI-01` | Missing or malformed VPA (`name@handle`) | 20 |
| `UPI-02` | Unknown PSP handle not in `data/upi_handles.json` | 15 |
| `UPI-03` | Payee name claims brand/authority while VPA looks personal (mostly digits) | 30 |
| `UPI-04` | Pre-filled amount AND urgency/refund/reward note | 20 |
| `UPI-05` | Amount ≥ ₹10,000 | 10 |
| `UPI-06` | Embedded URL in `url` param or note → analyzed via URL analyzer and merged | — |
| `UPI-07` | Currency (`cu`) specified and not `INR` | 15 |

### 5.3 APK Static Analyzer (`APK-01` to `APK-12`)
Uses `androguard.core.apk.APK` statically. Always records `package_name`, `version`, `app_label`, `file_sha256`, `signing_cert_sha256`, and `permissions` in `details`.

| ID | Rule | Points |
|---|---|---|
| `APK-01` | App label contains known brand name while package ID is not official | 35 |
| `APK-02` | Official package ID but signing certificate SHA-256 mismatches `brands.json` | 50 |
| `APK-03` | SMS permissions (`READ_SMS` / `RECEIVE_SMS` / `SEND_SMS`) | 15 |
| `APK-04` | Declares an Accessibility Service | 20 |
| `APK-05` | Declares a Device Admin receiver | 15 |
| `APK-06` | `SYSTEM_ALERT_WINDOW` (draw over other apps) | 10 |
| `APK-07` | `REQUEST_INSTALL_PACKAGES` | 8 |
| `APK-08` | `READ_CONTACTS` / `READ_CALL_LOG` | 8 |
| `APK-09` | Hardcoded Telegram bot API URL, raw IP URL, or unencrypted HTTP endpoint in DEX strings | 15 |
| `APK-10` | Debug certificate or unsigned APK | 10 |
| `APK-11` | 6 or more dangerous-group permissions | 10 |
| `APK-12` | Optional VirusTotal SHA-256 hash lookup (`VT_API_KEY`, disk-cached, rate-limited, ≥ 5 engines) | 30 |

---

## 6. Testing & Evaluation Results

### 6.1 Unit & Integration Tests
Command: `.venv\Scripts\pytest.exe -v`
- **Result**: **99 passed** (0 failures, 0 warnings).
- Coverage includes positive and negative tests for every URL, UPI, QR, APK, and scoring rule, plus FastAPI endpoint tests (with `httpx`, `whois`, and `androguard` mocked in unit tests).

### 6.2 URL Dataset Evaluation
Command: `.venv\Scripts\python.exe eval\evaluate.py` on [eval/urls.csv](file:///d:/Project/upishield/eval/urls.csv) (`n = 54`: 27 benign, 27 phishing/scam, threshold = `30`):

| Metric | Value |
|---|---|
| True Positives (TP) | 26 |
| False Positives (FP) | 0 |
| False Negatives (FN) | 1 |
| True Negatives (TN) | 27 |
| **Precision** | **1.000** |
| **Recall** | **0.963** |
| **F1 Score** | **0.981** |
| **Accuracy** | **0.981** |

---

## 7. Security, Privacy & Limitations
- **Static-only APK inspection**: APKs uploaded to `/analyze/apk` or the Streamlit portal are constrained to 100 MB, written to a temporary file, parsed statically, and deleted in a `finally` block.
- **No file uploads to VirusTotal**: `APK-12` performs SHA-256 hash lookups only, caches responses in `.vt_cache.json`, and enforces the free-tier limits (4 req/min, 500 req/day).
- **Current manual gaps**:
  1. Official Play Store signing certificate SHA-256 hashes in [data/brands.json](file:///d:/Project/upishield/data/brands.json) should be populated from real installed copies so `APK-02` can verify official banking packages.
  2. Real labeled benign/malicious APKs (`eval/apks/benign/` and `eval/apks/malicious/`) are needed to run the APK confusion-matrix evaluation.

---

## 8. Future Work
- Bilingual Hindi explanations (`explanation_hi`) in `Finding` and the UI
- Lightweight ML classifier on APK permission/manifest features alongside the deterministic rule engine
- Automated domain/certificate hash refresh pipeline
