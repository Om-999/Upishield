# PROJECT_SPEC.md — UPIShield (working title)

## 1. Goal
A static-analysis toolkit that tells ordinary users whether a **link**, a **UPI QR code**, or an **Android APK** is likely a scam. Every result has a risk score (0–100), a risk level, and plain-language reasons. India-focused: UPI payments, Indian banks, fake banking APKs, quishing (QR phishing).

## 2. Scope

**In scope (MVP)**
- URL analyzer
- QR decoder + UPI link analyzer
- APK static analyzer (never executes the APK)
- Risk scoring engine
- FastAPI backend
- Streamlit dashboard
- pytest tests + evaluation script

**Out of scope — do NOT build unless explicitly asked**
- Machine learning (future work)
- Dynamic analysis / running or installing APKs
- Native Android app
- User accounts, databases, authentication
- Chrome extension (stretch goal, only after MVP is done)

## 3. Tech stack
- Python 3.11 or 3.12, virtualenv in `.venv/`
- FastAPI + uvicorn, `python-multipart` for uploads
- `androguard` — APK parsing
- `opencv-python-headless` — QR decoding (`cv2.QRCodeDetector`); `pyzbar` only as optional fallback
- `tldextract`, `rapidfuzz` — domain parsing, lookalike detection
- `httpx` — redirects / URL resolution
- `python-whois` — domain age
- `streamlit` — dashboard
- `pytest` — tests

Ask before adding any new dependency.

## 4. Folder structure
```
upishield/
├─ PROJECT_SPEC.md
├─ README.md
├─ requirements.txt
├─ .env.example            # VT_API_KEY=   (optional)
├─ .gitignore              # must include: .venv/ .env samples/ __pycache__/ *.apk
├─ data/
│  ├─ brands.json          # official domains, package names, signing cert SHA-256
│  ├─ upi_handles.json     # known UPI PSP handles (@ybl, @oksbi, @paytm ...)
│  └─ keywords.json        # scam keywords, suspicious TLDs, shorteners
├─ engine/
│  ├─ models.py            # Finding, AnalysisResult
│  ├─ scoring.py
│  ├─ url_analyzer.py
│  ├─ qr_decoder.py
│  ├─ upi_analyzer.py
│  └─ apk_analyzer.py
├─ api/main.py
├─ dashboard/app.py
├─ tests/
├─ eval/                   # labeled datasets + evaluate.py
├─ samples/                # git-ignored; APK samples live here (never commit)
└─ docs/                   # report chapters, diagrams
```

## 5. Common data model
```
Finding:
  rule_id: str            # e.g. "URL-01"
  title: str
  severity: "low" | "medium" | "high"
  points: int
  explanation: str        # plain language, 1–2 sentences, no jargon

AnalysisResult:
  target_type: "url" | "upi" | "qr" | "apk"
  target: str
  score: int              # min(100, sum of points)
  level: "Low risk" | "Suspicious" | "High risk"
  findings: list[Finding]
  details: dict           # raw extracted info (package name, hashes, params ...)
  summary: str            # one-line verdict
```
Level thresholds (constants in `scoring.py`, tuned during evaluation): 0–29 Low risk, 30–59 Suspicious, 60–100 High risk.

Each rule = one small function returning `Finding | None`. Each module keeps a rule table; scoring just sums the findings.

## 6. Modules

### 6.1 URL analyzer — `url_analyzer.py`
| ID | Rule | Points |
|---|---|---|
| URL-01 | Registered domain within edit distance ≤2 of an official domain in `brands.json` but not equal (lookalike) | 35 |
| URL-02 | Brand name appears in subdomain/path but registered domain is not official | 25 |
| URL-03 | Punycode / IDN homograph (`xn--`) | 30 |
| URL-04 | URL shortener (also resolve and analyze the final URL) | 10 |
| URL-05 | Raw IP address as host | 30 |
| URL-06 | Suspicious TLD (.xyz, .top, .click, ...) | 10 |
| URL-07 | Scam keywords in URL (kyc, verify, refund, reward, blocked, update ...) | 10 |
| URL-08 | No HTTPS | 10 |
| URL-09 | Domain age < 30 days (WHOIS). If lookup fails: 0 points, add an info note "could not verify" | 25 |
| URL-10 | More than 3 redirects | 10 |
| URL-11 | Link points to an `.apk` download | 25 |
| URL-12 | `.bank.in` or `bank-in` spoofing on a non-`.bank.in` domain | 30 |
| URL-13 | Hosted on a private PSL user-hosting platform | 15 |
| URL-14 | Random-looking label in hostname (all-digits ≥5 or mixed ≥8 with ≥30% digits) | 10 |

Network rules: timeout 5 s, follow at most 5 redirects manually, never download or execute response bodies.

### 6.2 QR + UPI analyzer — `qr_decoder.py`, `upi_analyzer.py`
`qr_decoder`: image → raw string. Route: `upi://` → UPI analyzer, `http(s)://` → URL analyzer, anything else → "unknown payload" result.

`upi_analyzer`: parse `upi://pay?pa=&pn=&am=&cu=&tn=&mc=&tr=&url=`.

| ID | Rule | Points |
|---|---|---|
| UPI-00 | Always shown, 0 points: "Scanning a UPI QR or approving a request only sends money out. You never need to scan or enter your PIN to receive money." | 0 |
| UPI-01 | Malformed / invalid VPA (`name@handle`) | 20 |
| UPI-02 | Unknown PSP handle (not in `upi_handles.json`) | 15 |
| UPI-03 | Payee name claims a brand/authority (refund, cashback, support, bank/govt names) while the VPA looks personal (mostly digits) | 30 |
| UPI-04 | Pre-filled amount AND note contains urgency/refund/reward words | 20 |
| UPI-05 | Amount ≥ ₹10,000 | 10 |
| UPI-06 | `url` param or note contains a link → run URL analyzer and merge its findings | — |
| UPI-07 | Currency is not INR | 15 |
| UPI-08 | Conflicting duplicate critical parameters (`pa`, `am`, or `cu` repeated with different values) | 30 |
| QR-01 | Non-payment app-launch QR scheme (`sms:`, `smsto:`, `mms:`, `mmsto:`, `intent:`) | 35 |

### 6.3 APK analyzer — `apk_analyzer.py`
Use androguard to read manifest, permissions, components, signing certificate, strings. **Static only. Never run, install, or open the APK.**

| ID | Rule | Points |
|---|---|---|
| APK-01 | App label contains a known brand name but package name is not an official one | 35 |
| APK-02 | Package name IS an official one but signing cert SHA-256 does not match `brands.json` | 50 |
| APK-03 | SMS permissions (READ_SMS / RECEIVE_SMS / SEND_SMS) | 15 |
| APK-04 | Declares an Accessibility Service | 20 |
| APK-05 | Declares a Device Admin receiver | 15 |
| APK-06 | SYSTEM_ALERT_WINDOW (draw over other apps) | 10 |
| APK-07 | REQUEST_INSTALL_PACKAGES | 8 |
| APK-08 | READ_CONTACTS / READ_CALL_LOG | 8 |
| APK-09 | Hardcoded Telegram bot API URL, raw IPs, or non-HTTPS endpoints in strings | 15 |
| APK-10 | Debug certificate or unsigned APK | 10 |
| APK-11 | 6 or more dangerous-group permissions | 10 |
| APK-12 | (Optional, needs `VT_API_KEY`) SHA-256 lookup on VirusTotal, ≥5 engines flag it | 30 |

APK-12 rules: hash lookup only (never upload the file), cache results on disk, respect the free tier (4 req/min, 500 req/day), and the whole tool must work without a key.

Always put these in `details`: package name, version, app label, file SHA-256, signing cert SHA-256, full permission list.

### `data/brands.json` shape (verify every value yourself)
```json
{
  "PhonePe": {
    "domains": ["phonepe.com"],
    "packages": { "com.phonepe.app": ["<cert SHA-256 from a real installed copy>"] },
    "keywords": ["phonepe"]
  }
}
```
Get official package names from the Play Store URL (`id=` parameter) and cert hashes from the real app pulled off a phone. Never copy hashes from random websites.

## 7. API (FastAPI)
- `GET  /health`
- `POST /analyze/url`  body `{ "url": "..." }`
- `POST /analyze/upi`  body `{ "upi_uri": "upi://pay?..." }`
- `POST /analyze/qr`   multipart image
- `POST /analyze/apk`  multipart file, max 100 MB, saved to a temp file and **deleted after analysis**

All return `AnalysisResult` JSON.

## 8. Dashboard (Streamlit)
Three tabs: Link, UPI/QR, APK. Show a risk meter with color, the level, the list of findings with explanations, and an expander with raw `details`.

## 9. Testing and evaluation
- pytest: every rule gets at least one positive and one negative test
- No real network calls in unit tests (mock `httpx` and WHOIS)
- `eval/evaluate.py`: reads a labeled CSV (URLs) and a labeled folder (APKs), prints confusion matrix, precision, recall, and a comparison column against VirusTotal where available
- Targets: 50+ URLs (benign + phishing), 10–15 APKs (legit + malicious)

## 10. Rules for the coding agent
1. Work on ONE module per task. Do not modify files outside that task.
2. Type hints, docstrings, small functions, PEP 8.
3. Write pytest tests together with the code and run them before saying you are done.
4. NEVER execute, install, or open APK or malware samples. Static parsing only.
5. Do not read or write `samples/` unless the task explicitly says so.
6. No secrets in code. Use `.env` (`VT_API_KEY` is optional).
7. Explanations must be understandable by a non-technical person.
8. Ask before adding a dependency or changing the data model.
9. At the end of each task, summarize: what changed, how to run it, what is left.

## 11. Milestones (6 weeks)
| Week | Deliverable |
|---|---|
| 1 | Project setup, models, scoring, URL analyzer + tests |
| 2 | QR decoder, UPI analyzer + tests |
| 3 | APK analyzer + brands.json with real cert hashes |
| 4 | FastAPI endpoints + Streamlit dashboard |
| 5 | Evaluation on real data, bug fixes (extension only if everything above is done) |
| 6 | Demo video, final report, buffer |

## 12. Stretch goals (only after MVP)
Chrome extension (MV3) calling the API · Hindi explanations (`explanation_hi`) · ML classifier on permission features (otherwise list under Future Work in the report)
