# UPIShield

**UPIShield** is an India-focused static-analysis toolkit that helps users evaluate whether a **web link (URL)**, a **UPI QR code / payment URI**, or an **Android APK** is likely a scam or malware. Every scan produces a **0–100 risk score**, a **risk level** (`Low risk`, `Unverified`, `Suspicious`, or `High risk`), and **plain-language explanations** of every triggered rule.

---

## Key Features

### 1. URL Phishing & Scam Analyzer (`engine/url_analyzer.py`)
Runs 14 static and metadata heuristics (`URL-01`–`URL-14`) without downloading or executing page bodies:
- **Lookalike & brand spoofing**: Detects registered domains within edit distance ≤ 2 of official brands in `data/brands.json` (`URL-01`), brand keywords abused in subdomains or paths (`URL-02`), and `.bank.in` / `bank-in` spoofing (`URL-12`).
- **Obfuscation & infrastructure checks**: Flags Punycode/IDN homographs (`xn--`, `URL-03`), raw IP hosts (`URL-05`), suspicious TLDs (`URL-06`), scam keywords (`kyc`, `refund`, `verify`, etc., `URL-07`), missing HTTPS (`URL-08`), private PSL user-hosting platforms (`URL-13`), and random-looking host labels (`URL-14`).
- **Safe redirect & domain age checks**: Resolves URL shorteners (`URL-04`) and flags > 3 redirects (`URL-10`) using a 5-second timeout and at most 5 manual redirects; flags `.apk` download links (`URL-11`); checks WHOIS domain age < 30 days (`URL-09`, falling back to a 0-point `"could not verify"` note if WHOIS fails).

### 2. QR Code Decoder & UPI Payment Analyzer (`engine/qr_decoder.py`, `engine/upi_analyzer.py`)
- **QR decoding**: Extracts payloads from uploaded images using OpenCV (`cv2.QRCodeDetector`, with optional `pyzbar` fallback if installed).
- **Payload routing**: Routes `upi://` payloads to the UPI analyzer, `http(s)://` payloads to the URL analyzer, flags non-payment app-launch schemes (`sms:`, `smsto:`, `mms:`, `mmsto:`, `intent:` via `QR-01`), and handles unknown payloads (`QR-00`).
- **UPI scam heuristics (`UPI-00`–`UPI-08`)**: Always displays a 0-point PIN/QR safety reminder (`UPI-00`); detects malformed VPAs (`UPI-01`), unknown PSP handles not in `data/upi_handles.json` (`UPI-02`), brand/authority payee names paired with personal/numeric VPAs (`UPI-03`), pre-filled amounts combined with urgency/reward notes (`UPI-04`), amounts ≥ ₹10,000 (`UPI-05`), embedded links routed through the URL analyzer, non-INR currencies (`UPI-07`), and conflicting duplicate `pa`/`am`/`cu` parameters (`UPI-08`).

### 3. Static Android APK Analyzer & Signature Verifier (`engine/apk_analyzer.py`, `engine/apk_verifier.py`)
**Static analysis only — never installs, opens, or executes APKs.**
- **12 detection rules (`APK-01`–`APK-12`)**:
  - Brand-label impersonation with an unofficial package ID (`APK-01`)
  - Cryptographic signature verification & certificate SHA-256 pinning against `data/brands.json` (`APK-02`)
  - High-risk permissions & manifest components: SMS read/receive/send (`APK-03`), Accessibility Service (`APK-04`), Device Admin receiver (`APK-05`), `SYSTEM_ALERT_WINDOW` overlay (`APK-06`), `REQUEST_INSTALL_PACKAGES` (`APK-07`), contacts/call-log access (`APK-08`), debug/unsigned APKs (`APK-10`), and informational dangerous-permission count (`APK-11`)
  - Hardcoded Telegram bot API URLs, public raw IP endpoints, and non-HTTPS links extracted from DEX bytecode (`APK-09`)
  - Optional VirusTotal SHA-256 hash lookup (`APK-12`) when `VT_API_KEY` is configured (hash-only lookup, local `.vt_cache.json` cache, 4 req/min and 500 req/day rate limits)
- **v1 / v2 / v3 signature verification (`engine/apk_verifier.py`)**: Independently verifies APK Signature Scheme v3, v2, and v1 (JAR PKCS#7/CMS + `.SF` + `MANIFEST.MF` + ZIP entries, including `X-Android-APK-Signed` downgrade protection). Verified official apps downgrade `APK-03`, `APK-08`, `APK-09`, and `APK-11` to 0-point informational findings.

### 4. Risk Scoring Engine, Web UI, API & Browser Extension
- **Scoring engine (`engine/scoring.py`, `engine/models.py`)**: Aggregates findings into a capped 0–100 score and assigns `Low risk` (0–29), `Suspicious` (30–59), `High risk` (60–100), or `Unverified`.
- **FastAPI backend (`api/main.py`)**: Exposes `/health` and `/analyze/{url,upi,qr,apk}` endpoints with CORS, rate limiting, upload size/pixel caps, and automatic temp-file cleanup.
- **Streamlit dashboard (`dashboard/app.py`)**: Dark-themed UI with dedicated tabs for **Link**, **UPI / QR**, and **APK** scanning, a color-coded risk badge, plain-language findings, and a raw `details` expander.
- **Chrome Extension (MV3) (`extension/`)**: Lightweight popup (`UPIShield Link Checker`) that submits the active browser tab's URL to the local FastAPI backend.

---

## Technology Stack

- **Language & Runtime**: Python 3.11 / 3.12
- **Backend API**: FastAPI, Uvicorn, Pydantic, `python-multipart`, `python-dotenv`
- **Dashboard**: Streamlit
- **APK & Cryptography**: `androguard`, `cryptography`, `asn1crypto`
- **QR & Image Processing**: `opencv-python-headless`, Pillow (`PIL`)
- **URL & Domain Analysis**: `httpx`, `tldextract`, `rapidfuzz`, `python-whois`
- **Testing & Evaluation**: `pytest`, `pandas`
- **Browser Extension**: Chrome Manifest V3 (HTML/CSS/JS)

---

## Project Folder Structure

```text
upishield/
├─ api/
│  └─ main.py                 # FastAPI service (/health, /analyze/*)
├─ dashboard/
│  └─ app.py                  # Streamlit web dashboard
├─ data/
│  ├─ brands.json             # Official brand domains, packages, pinned cert SHA-256 hashes
│  ├─ keywords.json           # Scam keywords, suspicious TLDs, shorteners, private PSL hosts
│  └─ upi_handles.json        # Known UPI PSP handles (@ybl, @oksbi, @paytm, ...)
├─ docs/                      # Architecture notes, audit logs, test protocols, reports
├─ engine/
│  ├─ apk_analyzer.py         # Static APK metadata extraction and APK-01..APK-12 rules
│  ├─ apk_verifier.py         # Cryptographic v1/v2/v3 APK signature verifier
│  ├─ models.py               # Pydantic models (Finding, AnalysisResult)
│  ├─ qr_decoder.py           # QR image decoding and payload routing (QR-00, QR-01)
│  ├─ scoring.py              # Score summation, thresholds, verdict summary
│  ├─ upi_analyzer.py         # UPI URI parsing and UPI-00..UPI-08 rules
│  └─ url_analyzer.py         # URL normalization, redirect resolution, URL-01..URL-14 rules
├─ eval/                      # Evaluation scripts and labeled datasets (URLs, UPI, APKs)
├─ extension/                 # Chrome MV3 popup for scanning the active tab URL
├─ samples/                   # Git-ignored local APK samples (never committed)
├─ tests/                     # pytest unit and API tests
├─ .env.example               # Optional VT_API_KEY and ALLOWED_ORIGINS template
├─ .gitignore
├─ PROJECT_SPEC.md            # Project specification
├─ pytest.ini
├─ README.md
└─ requirements.txt
```

---

## Installation and Setup (Windows)

> **Prerequisites**: Python 3.11 or 3.12 installed and available on `PATH`.

1. **Clone the repository and enter the project directory**:
   ```powershell
   git clone <repository-url>
   cd upishield
   ```

2. **Create and activate a virtual environment**:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. **Install dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```

4. **Configure environment variables (optional)**:
   ```powershell
   Copy-Item .env.example .env
   ```
   Edit `.env` if needed:
   - `VT_API_KEY`: Optional VirusTotal API v3 key for `APK-12` hash lookups (the toolkit works without it).
   - `ALLOWED_ORIGINS`: Comma-separated CORS origins for the FastAPI backend (defaults to `http://localhost:8501,http://127.0.0.1:8501`).
   - `MAX_APK_MB`: Optional max APK upload size in MB for the API (defaults to `100`).

---

## Running the Application

Start the **FastAPI backend** and **Streamlit dashboard** in separate terminals (both with `.venv` activated):

### FastAPI Backend
```powershell
uvicorn api.main:app --reload --port 8000
```
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`
- Health check: `http://127.0.0.1:8000/health`

### Streamlit Dashboard
```powershell
streamlit run dashboard/app.py
```
- Opens in your browser at `http://localhost:8501`

*(Optional)* **Chrome Extension**: Load the `extension/` folder as an unpacked extension in `chrome://extensions` with Developer Mode enabled while the FastAPI backend is running on port `8000`.

---

## API Endpoints

All endpoints return JSON (`AnalysisResult` for `/analyze/*` endpoints) and are subject to per-IP rate limiting (`30` requests/minute).

| Method | Path | Request Format | Description |
|---|---|---|---|
| `GET` | `/health` | — | Returns `{"status": "ok"}`. |
| `POST` | `/analyze/url` | JSON: `{"url": "https://..."}` | Analyzes a URL for phishing/scam indicators. |
| `POST` | `/analyze/upi` | JSON: `{"upi_uri": "upi://pay?..."}` | Analyzes a `upi://` payment URI. |
| `POST` | `/analyze/qr` | `multipart/form-data` (`file`) | Decodes a QR image (max 5 MB, max 25 MP) and analyzes its payload. |
| `POST` | `/analyze/apk` | `multipart/form-data` (`file`) | Statically analyzes an APK (default max 100 MB) and deletes the temp file afterward. |

---

## Testing

Unit and API tests use `pytest` with mocked network/WHOIS calls (no live network requests or real malware execution required):

```powershell
pytest
```

To run a specific test module, for example the APK analyzer tests:

```powershell
pytest tests/test_apk_analyzer.py
```

---

## Security Considerations

- **Static-only APK inspection**: APKs are parsed statically with `androguard`, `zipfile`, `asn1crypto`, and `cryptography`. They are never installed, opened, or executed.
- **No file uploads to VirusTotal**: `APK-12` only queries VirusTotal using the file's SHA-256 digest when `VT_API_KEY` is set; APK binaries are never uploaded.
- **Ephemeral APK storage**: Uploaded APKs in `POST /analyze/apk` are written to a temporary file and deleted in a `finally` block immediately after analysis.
- **Safe URL & QR handling**: `url_analyzer` enforces a 5-second timeout, follows at most 5 redirects manually, and never downloads response bodies. `api/main.py` enforces a 5 MB upload cap and 25-megapixel Pillow limit on QR images to mitigate decompression bombs.
- **API hardening**: Per-IP rate limiting (30 requests/minute), explicit CORS origin allowlisting (`ALLOWED_ORIGINS`), and generic `500` error responses that suppress internal stack traces.

---

## Future Scope

Based on `PROJECT_SPEC.md` and `docs/FUTURE_WORK.md`:
- **APK signature verifier refinements**: Investigating and resolving edge cases recorded after the freeze (e.g., `MD5withRSA` v1 signatures and `v2`/`v3` vs. `jarsigner` discrepancies).
- **Malicious APK evaluation**: Executing the pre-registered 50-sample malicious APK evaluation protocol (`eval/apk_malicious_protocol.md`).
- **Certificate pin expansion**: Adding verified reference certificate SHA-256 hashes for remaining official packages in `data/brands.json` (e.g., Google Pay, Axis Bank, Kotak Mahindra Bank).
- **Stretch goals**: Hindi plain-language explanations (`explanation_hi`) and an ML classifier trained on permission/static features.

---

## Author

- **om-999**
