# UPIShield Security & Quality Audit

**Date:** 2026-12-07  
**Scope:** Read-only security and quality audit of `PROJECT_SPEC.md`, `engine/`, `api/`, `dashboard/`, `extension/`, `tests/`, `eval/`, and `data/`.  
**Test Baseline:** `pytest` (`.venv\Scripts\pytest.exe -v`) — **99 passed in 2.46s**.

---

## 1. SSRF in URL Redirect Resolution (`engine/url_analyzer.py`)

### Findings

1. **[High]** `engine/url_analyzer.py:418-443` (`resolve_url_redirects`) — **No SSRF IP/CIDR blocking or DNS resolution check on initial URL or redirect hops.**  
   Loopback (`127.0.0.0/8`, `::1`), private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local (`169.254.0.0/16`, `fe80::/10`), and cloud-metadata (`169.254.169.254`) addresses are never blocked, and DNS is never resolved/validated prior to connecting on any hop, allowing SSRF via direct IP or DNS rebinding/redirect.  
   **Fix:** Resolve the hostname via `socket.getaddrinfo()` on the initial URL and every redirect hop, and reject any non-global/private/loopback/link-local/reserved IP before opening the `httpx` connection.

2. **[Medium]** `engine/url_analyzer.py:96-97,432,438` (`parse_url`, `resolve_url_redirects`) — **Non-`http(s)` schemes are not explicitly rejected.**  
   `parse_url` accepts any scheme containing `://` (e.g., `file://`, `ftp://`, `gopher://`), and `resolve_url_redirects` does not validate `urlparse(next_url).scheme in {"http", "https"}` before following a `Location` redirect header.  
   **Fix:** Enforce an explicit `scheme in {"http", "https"}` allowlist in `parse_url` and on every `next_url` hop in `resolve_url_redirects`.

3. **[Low]** `engine/url_analyzer.py:25-26,427-435` (`resolve_url_redirects`) — **Timeout, redirect cap, and body-skipping verified, but `GET` is used instead of `HEAD`.**  
   `NETWORK_TIMEOUT_SECONDS = 5.0`, `MAX_REDIRECTS = 5`, and `client.stream("GET", ...)` (reading only `status_code` and `headers["location"]` without reading the body) are properly enforced; however, `GET` still prompts servers to begin transmitting response bodies over the socket.  
   **Fix:** Prefer `HEAD` requests (falling back to streaming `GET` only on `405 Method Not Allowed`) and close the stream immediately after reading headers.

---

## 2. APK Upload Endpoint (`api/main.py`, `engine/apk_analyzer.py`, `dashboard/app.py`)

- **Confirmed:** APKs are never executed, installed, or opened; `engine/apk_analyzer.py` performs static-only parsing via `androguard.core.apk.APK` and `cryptography.x509`.
- **Confirmed:** `api/main.py:88-98` enforces the 100 MB (`MAX_APK_BYTES`) limit while streaming 1 MB chunks, raising HTTP 413 before the full file is buffered.
- **Confirmed:** `api/main.py:108-110` deletes the temp file in a `finally` block even on errors.
- **Confirmed:** `api/main.py:86` uses `tempfile.NamedTemporaryFile(delete=False, suffix=".apk")`, ignoring `file.filename` and preventing path traversal.

### Findings

1. **[Medium]** `engine/apk_analyzer.py:246-251` (`extract_apk_metadata`) — **No decompression/zip-bomb guard or exception isolation around `androguard` parsing.**  
   While `api/main.py:106-107` catches exceptions at the HTTP layer, `APK(str(path))`, `get_android_manifest_xml()`, and `get_all_dex()` have no uncompressed-size or entry-count limits, so a small (<100 MB) crafted zip bomb can exhaust memory/CPU.  
   **Fix:** Inspect the ZIP central directory with `zipfile.ZipFile` before invoking `androguard` to reject archives exceeding a total uncompressed size/entry threshold.

2. **[Medium]** `dashboard/app.py:731-733` (`main` APK tab) — **Streamlit APK upload buffers the entire file in memory before checking the 100 MB limit.**  
   `apk_bytes = apk_file.getvalue()` loads the full upload into RAM prior to `if len(apk_bytes) > MAX_APK_BYTES:`.  
   **Fix:** Read `apk_file` in 1 MB chunks up to `MAX_APK_BYTES` instead of calling `apk_file.getvalue()`.

---

## 3. `data/brands.json`

### Package Names and Certificate Hashes

| Brand | Package Name | Certificate SHA-256 Hashes in `data/brands.json` | Status |
|---|---|---|---|
| PhonePe | `com.phonepe.app` | `[]` (empty) | Missing cert hash; package name unverified offline |
| Google Pay | `com.google.android.apps.nbu.paisa.user` | `[]` (empty) | Missing cert hash; package name unverified offline |
| Paytm | `net.one97.paytm` | `[]` (empty) | Missing cert hash; package name unverified offline |
| BHIM | `in.org.npci.upiapp` | `[]` (empty) | Missing cert hash; package name unverified offline |
| SBI | `com.sbi.lotusintouch` | `[]` (empty) | Missing cert hash; package name unverified offline |
| HDFC Bank | `com.snapwork.hdfc` | `[]` (empty) | Missing cert hash; package name unverified offline |
| ICICI Bank | `com.csam.icici.bank.imobile` | `[]` (empty) | Missing cert hash; package name unverified offline |
| Axis Bank | `com.axis.mobile` | `[]` (empty) | Missing cert hash; package name unverified offline |
| Kotak Mahindra Bank | `com.msf.kbank.mobile` | `[]` (empty) | Missing cert hash; package name unverified offline |

### Findings

1. **[High]** `data/brands.json:1-65` — **All 9 official packages have empty (`[]`) signing certificate hash lists.**  
   No real signing certificate SHA-256 hashes are present, rendering `APK-02` completely inactive in production.  
   **Fix:** Populate each package entry in `data/brands.json` with verified SHA-256 signing certificate fingerprints extracted from official Play Store APKs.

2. **[High]** `engine/apk_analyzer.py:302-324` (`check_apk_cert_mismatch`) — **APK-02 silently passes when no expected certificate hash is available.**  
   When `expected_hashes` is `[]`, `if expected_hashes:` is `False` and the function returns `None`. Instead of silently passing (or falsely scoring high risk), `APK-02` must return an informational 0-point `"cannot verify"` finding (matching the `URL-09` pattern).  
   **Fix:** When `meta.package_name` matches a brand package with an empty `expected_hashes` list, return a 0-point `low` finding stating the certificate signature could not be verified.

---

## 4. `eval/urls.csv`

- **Provenance & Labeling:** There is no provenance documentation or labeling log. `git log` contains only the initial setup commit (`16c7fbf`), and the phishing URLs (e.g., `http://evil-site.tk/hdfc/aadhaar`, `http://hdfc.phishing-example.cf/kyc`) are clearly synthetic examples constructed to match `brands.json` and `keywords.json`.
- **Benign / Phishing Ratio:** **27 benign (`label=0`) : 27 phishing (`label=1`)** — 54 total URLs (50% / 50%).
- **Evaluation Leakage:** `eval/evaluate.py --offline` reports Precision `1.000`, Recall `0.963`, F1 `0.981` on `eval/urls.csv`, and `tests/test_eval.py:26-27` asserts `precision >= 0.9` and `recall >= 0.85` on this same file. Because the synthetic phishing URLs are built directly from the same brand names, TLDs, and keywords used by the rules, this is circular in-sample evaluation.

### Findings

1. **[Medium]** `eval/urls.csv:1-55` & `tests/test_eval.py:21-27` — **Synthetic, single-split dataset causes circular evaluation.**  
   Rules and tests are evaluated against synthetic URLs derived from the same rule dictionaries, with no held-out test set.  
   **Fix:** Replace synthetic entries with real-world labeled URLs (e.g., PhishTank/OpenPhish + Tranco), and use a domain-grouped 70/30 dev/test split where rules are tuned only on dev and `test_eval.py` does not assert accuracy thresholds on the tuning set.

---

## 5. Scoring and False Positives

### Rule Points Table

| Module | Rule ID | Rule Summary | Points |
|---|---|---|---|
| URL | `URL-01` | Lookalike domain (Levenshtein ≤ 2) | 35 |
| URL | `URL-02` | Brand keyword on non-official domain/path | 25 |
| URL | `URL-03` | Punycode (`xn--`) or non-ASCII hostname | 30 |
| URL | `URL-04` | Known URL shortener | 10 |
| URL | `URL-05` | Raw IP address host | 25 |
| URL | `URL-06` | Suspicious TLD | 10 |
| URL | `URL-07` | Scam/urgency keywords in URL | 10 |
| URL | `URL-08` | No HTTPS | 10 |
| URL | `URL-09` | Domain age < 30 days (`0` if WHOIS fails) | 25 (or 0) |
| URL | `URL-10` | More than 3 redirects | 10 |
| URL | `URL-11` | Path ends with `.apk` | 25 |
| UPI | `UPI-00` | Always-shown safety reminder | 0 |
| UPI | `UPI-01` | Missing or malformed VPA | 20 |
| UPI | `UPI-02` | Unknown PSP handle | 15 |
| UPI | `UPI-03` | Brand/authority name + personal numeric VPA | 30 |
| UPI | `UPI-04` | Pre-filled amount + urgency/scam note | 20 |
| UPI | `UPI-05` | Amount ≥ ₹10,000 | 10 |
| UPI | `UPI-06` | Embedded URL analysis (merged `URL-*` findings) | — |
| UPI | `UPI-07` | Non-INR currency | 15 |
| QR | `QR-00` | Unknown QR payload | 0 |
| APK | `APK-01` | Brand name in label + unofficial package | 35 |
| APK | `APK-02` | Official package + cert SHA-256 mismatch | 50 |
| APK | `APK-03` | SMS permissions (`READ`/`RECEIVE`/`SEND_SMS`) | 15 |
| APK | `APK-04` | Declares Accessibility Service | 20 |
| APK | `APK-05` | Declares Device Admin receiver | 15 |
| APK | `APK-06` | `SYSTEM_ALERT_WINDOW` permission | 10 |
| APK | `APK-07` | `REQUEST_INSTALL_PACKAGES` permission | 8 |
| APK | `APK-08` | `READ_CONTACTS` / `READ_CALL_LOG` | 8 |
| APK | `APK-09` | Hardcoded Telegram bot, raw IP, or HTTP URLs | 15 |
| APK | `APK-10` | Unsigned or debug certificate | 10 |
| APK | `APK-11` | ≥ 6 dangerous-group permissions | 10 |
| APK | `APK-12` | VirusTotal hash lookup (≥ 5 engines) | 30 |

### Benign URL False-Positive Test Results (Offline, Mocked 200 OK + 10-yr WHOIS)

Tested 39 well-known benign URLs (`google.com`, `sbi.co.in`, `hdfcbank.com`, `paytm.com`, `phonepe.com`, `github.com`, `wikipedia.org`, etc.):
- **Scored > "Low risk" (≥ 30, Suspicious):**
  - `https://www.icicidirect.com/refund` → **35 (Suspicious)** via `URL-02` (+25, `icici` on `icicidirect.com`) + `URL-07` (+10, `refund`)
  - `https://github.com/phonepe/phonepe-sdk/verify` → **35 (Suspicious)** via `URL-02` (+25, `phonepe` in path) + `URL-07` (+10, `verify`)
- **Scored 25 (Low risk, one 10-pt rule away from Suspicious):**
  - `https://github.com/phonepe/phonepe-sdk`, `https://www.icicidirect.com`, `https://www.kotakbank.com`, `https://www.kotak811.com`, `https://www.yonosbi.com`, `https://www.sbiyono.sbi`, `https://www.linkedin.com/company/phonepe`, `https://twitter.com/HDFC_Bank` (all triggered `URL-02`).

### Findings

1. **[Medium]** `engine/apk_analyzer.py:48-79,487-502` (`_DANGEROUS_PERMISSIONS`, `APK-11`) — **Permission double counting across `APK-03`, `APK-08`, and `APK-11`.**  
   `_DANGEROUS_PERMISSIONS` includes all permissions already scored by `APK-03` (SMS) and `APK-08` (Contacts/Call Log), counting them twice toward the risk score.  
   **Fix:** Exclude `_SMS_PERMISSIONS` and `_CONTACTS_CALL_PERMISSIONS` from the `APK-11` count or document/adjust weights to avoid double-counting.

2. **[Medium]** `engine/url_analyzer.py:155-188` (`check_brand_in_subdomain_or_path`, `URL-02`) — **High false-positive risk on legitimate sister domains and developer/social paths.**  
   Because `brands.json` only lists primary domains (e.g. `icicibank.com`, not `icicidirect.com`) and `URL-02` awards 25 points for brand keywords in paths (`github.com/phonepe/...`), any benign page with a single keyword (`refund`, `verify`, `kyc`) reaches 35 (`Suspicious`).  
   **Fix:** Add official sister/subsidiary domains to `brands.json` and reduce `URL-02` weight (or restrict path-only matches on major platforms) so legitimate links stay below 30.

3. **[Low]** `engine/upi_analyzer.py:157-190` (`UPI-01`, `UPI-02`) — **Malformed VPA double-penalized by `UPI-02`.**  
   A malformed VPA such as `a@b` triggers both `UPI-01` (+20) and `UPI-02` (+15, unknown handle `b`), totaling 35 (`Suspicious`) for a single invalid VPA field.  
   **Fix:** Skip `check_unknown_psp_handle` (`UPI-02`) when `check_invalid_vpa` (`UPI-01`) fails.

---

## 6. Chrome Extension (`extension/`)

- **Data sent & when:** When the popup opens (`DOMContentLoaded`), `extension/popup.js:23-31` reads the active tab's URL via `chrome.tabs.query` and populates the input box (if `http://` or `https://`). Only when the user clicks "Scan Link" or presses Enter does `scanUrl()` (`popup.js:78-111`) send `POST /analyze/url` with `{"url": targetUrl}`.
- **Manifest permissions (`extension/manifest.json:6-10`):** `permissions: ["activeTab"]` and `host_permissions: ["http://127.0.0.1:8000/*", "http://localhost:8000/*"]` — minimal for local development.
- **Backend URL:** `extension/popup.html:38` defaults to `http://127.0.0.1:8000` (editable in the UI under "API Settings", though `manifest.json` `host_permissions` only lists localhost).
- **Privacy implications:** Clicking "Scan Link" transmits the full active-tab URL—including sensitive query parameters, OAuth tokens, or session IDs—to the backend, which then also issues outbound HTTP requests and WHOIS lookups for that URL/domain.

### Findings

1. **[Low]** `extension/popup.js:97-101` (`scanUrl`) — **`resp.json()` is called unconditionally before checking `resp.ok` or content-type.**  
   If the API or a proxy returns a non-JSON error (e.g., 502 HTML), `resp.json()` throws a `SyntaxError` that is caught and reported as "Could not reach the UPIShield API".  
   **Fix:** Check `resp.ok` and parse JSON inside a separate try/catch so HTTP errors display the actual status code.

---

## 7. API Hardening (`api/main.py`)

### Findings

1. **[High]** `api/main.py:25-30` (`CORSMiddleware`) — **Wildcard CORS (`allow_origins=["*"]`) exposes the local API to any website.**  
   Any malicious webpage visited by the user can issue cross-origin `POST /analyze/url` requests to `127.0.0.1:8000`, abusing the backend as an SSRF or WHOIS/scanning proxy.  
   **Fix:** Restrict `allow_origins` to explicit local origins (e.g., `http://localhost:8501` and the specific `chrome-extension://<id>`).

2. **[High]** `api/main.py:69-76` (`analyze_qr_endpoint`) — **Unbounded `await file.read()` allows memory exhaustion DoS.**  
   Unlike `/analyze/apk`, `/analyze/qr` reads the entire uploaded file into memory with no size limit.  
   **Fix:** Enforce a streaming size limit (e.g., 10 MB) on `/analyze/qr` uploads and return HTTP 413 if exceeded.

3. **[Medium]** `api/main.py:106-107` (`analyze_apk_endpoint`) — **Raw exception message leaked in HTTP 400 response.**  
   `detail=f"Invalid APK file: {exc}"` exposes internal exception strings (and potentially temp paths or parser internals) to callers.  
   **Fix:** Log `exc` server-side and return a generic `"Invalid or corrupted APK file."` error message.

4. **[Medium]** `api/main.py:33-43,51-76` — **No rate limiting and minimal input validation.**  
   There is no rate limiting on any endpoint (allowing outbound HTTP/WHOIS flood via `/analyze/url` or CPU/disk exhaustion via `/analyze/apk`), and `UrlRequest`/`UpiRequest` only enforce `min_length=1` with no `max_length`.  
   **Fix:** Add `max_length` bounds on `UrlRequest.url` and `UpiRequest.upi_uri`, and add per-IP rate limiting middleware (e.g., `slowapi`).

---

## 8. Tests (`tests/`)

- **Pytest run:** `99 passed in 2.46s` (`.venv\Scripts\pytest.exe -v`).
- **Network calls in tests:** **None.** All test suites (`test_api.py`, `test_apk_analyzer.py`, `test_eval.py`, `test_qr_decoder.py`, `test_upi_analyzer.py`, `test_url_analyzer.py`) mock `httpx.Client`, `whois.whois`, and `androguard.core.apk.APK`.

### Findings

1. **[Low]** `tests/test_upi_analyzer.py:132-141` (`UPI-06`) — **`UPI-06` lacks a dedicated negative test.**  
   All `URL-01`..`URL-11`, `UPI-01`..`UPI-05`, `UPI-07`, and `APK-01`..`APK-12` rules have both positive and negative unit tests, whereas `UPI-06` only has a positive test (`test_upi06_merges_embedded_url_findings`).  
   **Fix:** Add a negative unit test verifying `UPI-06` adds no `URL-*` findings when `url` and `tn` contain no links or only a clean HTTPS link.

---

## 9. Spec Deviations (`PROJECT_SPEC.md`)

1. **[Medium]** `extension/` vs `PROJECT_SPEC.md:22,191,195` — **Chrome extension built despite being out-of-scope until MVP and evaluation are complete.**  
   `PROJECT_SPEC.md` states the Chrome extension is out-of-scope / a stretch goal only after MVP and evaluation, yet `extension/` was implemented while `brands.json` cert hashes and `eval/apks/` remain incomplete.  
   **Fix:** Complete MVP items (`brands.json` cert hashes, `eval/apks/` evaluation) before maintaining or shipping `extension/`.

2. **[High]** `data/brands.json` vs `PROJECT_SPEC.md:46,143-153,189` — **Official signing certificate SHA-256 hashes are missing.**  
   Spec requires real certificate hashes from installed apps; all 9 brands currently have `[]`.  
   **Fix:** Populate `data/brands.json` with verified certificate SHA-256 hashes from official APKs.

3. **[Medium]** `eval/apks/` vs `PROJECT_SPEC.md:170-171` — **Missing labeled APK evaluation dataset (10–15 APKs).**  
   `eval/evaluate.py` skips APK evaluation because `eval/apks/` does not exist.  
   **Fix:** Create `eval/apks/benign/` and `eval/apks/malicious/` with 10–15 labeled APKs and run `eval/evaluate.py`.

4. **[Low]** `dashboard/app.py:649-656` vs `PROJECT_SPEC.md:165` — **Dashboard has 4 tabs instead of 3.**  
   Spec specifies three tabs (Link, UPI/QR, APK); implementation adds a fourth tab ("Rule Engine") plus sidebar presets and scan history.  
   **Fix:** Update `PROJECT_SPEC.md` Section 8 to document the Rule Engine tab and sidebar features.

---

## Could not verify

- **Authenticity of `data/brands.json` package names:** Could not verify against the Google Play Store whether all 9 package names (`com.phonepe.app`, `com.sbi.lotusintouch`, `com.snapwork.hdfc`, etc.) are currently the exact, sole official package IDs for each brand without external Play Store queries.
- **Provenance and original author of `eval/urls.csv`:** Could not verify who authored `eval/urls.csv` or the exact labeling criteria used, as there is no metadata/changelog and `git log` contains only the initial setup commit (`16c7fbf`).
- **Live WHOIS / live redirect false-positive rates:** Benign URL false-positive testing was run offline with mocked HTTP 200 and 10-year-old WHOIS responses; live network behavior (e.g., WHOIS failures on `.co.in`/`.sbi` or multi-hop CDN/SSO redirects on banking portals) could not be verified without making external network calls.
- **Real APK parsing behavior with `androguard`:** Per audit rules, no real APKs were downloaded, opened, or parsed; `androguard` behavior on malformed or real-world banking APKs could not be verified.
