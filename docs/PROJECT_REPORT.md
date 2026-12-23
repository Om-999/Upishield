# UPIShield: Project Report

# 1. Introduction

## 1.1 Problem

UPI users in India receive payment links, QR codes, web links and app files from people they do not know. Some are used to trick users into paying money or installing a harmful app. An ordinary user has little help in judging them before acting.

## 1.2 Objective

UPIShield is a toolkit that checks a web link, a UPI payment request or QR code, or an Android APK and returns a score from 0 to 100, a risk level and plain-language reasons.

## 1.3 Scope

The checks are rule-based. APK files are read but never installed or run. The project includes an API, a dashboard and a Chrome extension; the extension checks web links only. UPIShield gives warning signs. It does not certify that anything is safe.

# 2. Background

UPI lets users pay through a payment ID or a QR code. A common fraud presents an outgoing payment as money coming in, for example as a refund or cashback. NPCI's guidance is that the UPI PIN is not required to receive money and that a QR code is scanned only to pay [1]. A Department of Telecommunications advisory also warns about unexpected payment requests, links and app installations [2].

Existing defences include phishing blocklists such as the OpenPhish feed, and file reputation services such as VirusTotal. These depend on a threat already being known. UPIShield instead applies explainable rules to the link, payment request or app itself, and can optionally look up an APK hash on VirusTotal.

# 3. System Design

```mermaid
flowchart LR
    EXT[Chrome extension] -->|URL only| API[FastAPI backend]
    API --> URL[URL analyzer]
    API --> QR[QR decoder]
    API --> UPI[UPI analyzer]
    API --> APK[APK analyzer]
    DASH[Streamlit dashboard] --> URL
    DASH --> QR
    DASH --> UPI
    DASH --> APK
    QR --> UPI
    QR --> URL
    UPI -->|embedded link| URL
    URL --> S[Scoring engine]
    UPI --> S
    APK --> S
```

| Part | Role |
|---|---|
| `engine/` | Analyzers, scoring and result models |
| `data/` | Brand, UPI handle and keyword lists |
| `api/` | FastAPI endpoints |
| `dashboard/` | Streamlit interface |
| `extension/` | Manifest V3 link checker |
| `eval/`, `tests/` | Evaluation scripts and 222 automated tests |

Every analyzer returns the same structure: score, level, findings and a summary.

# 4. Implementation

Each rule that fires adds its points. The score is capped at 100. 0–29 is Low risk, 30–59 Suspicious and 60–100 High risk.

## 4.1 URL rules

| Rule | What it detects | Points |
|---|---|---|
| URL-01 | Domain 1 or 2 character edits away from an official brand domain | 35 |
| URL-02 | Brand keyword in the hostname of an unofficial site | 25 |
| URL-02 | Brand keyword only in the path (not on a trusted platform) | 10 |
| URL-03 | Punycode or non-ASCII lookalike characters | 30 |
| URL-04 | URL shortener | 10 |
| URL-05 | IP address used as the host | 30 |
| URL-06 | Suspicious top-level domain | 10 |
| URL-07 | Scam or urgency keywords | 10 |
| URL-08 | No HTTPS | 10 |
| URL-09 | Very new domain (0-point note if the lookup fails) | 25 |
| URL-10 | More than 3 redirects | 10 |
| URL-11 | Direct link to an APK file | 25 |
| URL-12 | "bank.in" or "bank-in" imitation on a domain that is not .bank.in | 30 |
| URL-13 | Page on a free or user-hosting platform | 15 |
| URL-14 | Numeric or machine-generated label in the address | 10 |
| BANK-IN | Genuine .bank.in domain (information only) | 0 |
| URL-SAFE | Live checks skipped for a local, private or restricted address | 0 |
| URL-NET | Website could not be reached | 0 |

## 4.2 UPI rules

| Rule | What it detects | Points |
|---|---|---|
| UPI-00 | Safety reminder, always shown | 0 |
| UPI-01 | Missing or malformed UPI ID | 20 |
| UPI-02 | Unknown payment handle | 15 |
| UPI-03 | Brand or authority payee name with a personal-looking UPI ID | 30 |
| UPI-04 | Pre-filled amount with an urgency, refund or reward note | 20 |
| UPI-05 | Amount of ₹10,000 or more | 10 |
| UPI-07 | Currency other than INR | 15 |
| UPI-08 | Same critical field (pa, am, cu) given twice with different values | 30 |

A web link embedded in a UPI request is also analysed with the URL rules.

### QR rules

A QR code holding a `upi://` request goes to the UPI rules, and a web link goes to the URL rules. Other content is covered below.

| Rule | What it detects | Points |
|---|---|---|
| QR-00 | Other scheme that cannot be checked (information only) | 0 |
| QR-01 | QR code that opens a messaging or other app (`sms:`, `smsto:`, `mms:`, `mmsto:`, `intent:`) | 35 |

An unrecognised QR code scores 0. This does not mean it is safe.


## 4.3 APK rules

The APK is read statically and is never installed or run.

| Rule | What it detects | Points |
|---|---|---|
| APK-01 | Brand name in the app label with an unofficial package name | 35 |
| APK-02 | Official package with a different signing key or invalid signature (pinned packages only) | 60 |
| APK-03 | SMS permissions | 15 |
| APK-04 | Accessibility service | 20 |
| APK-05 | Device admin receiver | 15 |
| APK-06 | Draw over other apps | 10 |
| APK-07 | Install other apps | 8 |
| APK-08 | Contacts or call-log access | 8 |
| APK-09 | Telegram bot URL or public IP address in the code | 15 |
| APK-10 | Unsigned or debug-signed | 10 |
| APK-11 | Six or more other dangerous permissions (information only) | 0 |
| APK-12 | VirusTotal hash lookup, 5 or more engines (optional) | 30 |

For a verified official app, APK-03, APK-08, APK-09 and APK-11 add no points.

# 5. Evaluation

## 5.1 Method

The URL rules, points and threshold were frozen before the test split was evaluated, and the test split was run once. The headline threshold is 30 (Suspicious) and 60 is secondary. The evaluation was offline, so the domain-age (URL-09) and redirect rules could not score. Intervals are 95% Wilson intervals.

Benign URLs come from the Tranco list (ID 648YX). Phishing URLs come from the OpenPhish community feed and Phishing.Database.

## 5.2 URL results (random slice, threshold 30)

| Measure | By URL row | By unique host |
|---|---|---|
| Precision | 1.000 | 1.000 |
| Recall | 12.7% (19/150; 8.3–18.9%) | 12.3% (18/146; 7.9–18.6%) |
| False-positive rate | 0% (0/452; 0–0.84%) | 0% (0/226; 0–1.67%) |

| Phishing type | Detected |
|---|---|
| Raw IP address | 19/19 |
| Hosted on a popular domain | 0/36 |
| Dedicated phishing domain | 0/95 |

At threshold 60 no phishing URL was detected (0/150). On the India keyword slice, which is noisy and keyword-selected, recall at threshold 30 was 1/17. The 15 hand-picked benign Indian URLs produced no false positives.

**Interpretation.** The URL rules raised no false alarms on this sample but missed most phishing. Every detection in the random slice was a raw IP address. A "Low risk" result therefore does not mean a link is safe.

## 5.3 UPI and QR scenarios

Of 18 hand-written scenarios, 16 passed as expected and 2 that had been recorded as known gaps were closed. None failed. The scenarios are synthetic and written by the developer, so they show intended behaviour and are not a measure of real-world accuracy.

## 5.4 APK false positives

On 95 Google Play apps from AndroZoo with no VirusTotal detections, 1 was flagged: 1.05% (95% interval 0.19–5.72%). This says nothing about detection of malicious apps.

Two of the 95 apps were reported as having an invalid signature, which added no points. For one (v1 signature only), jarsigner verified the signature when weak algorithms were allowed, so this is a likely false alarm; the verifier does not support MD5. For the other, v1 verified but v2/v3 was not independently checked.

# 6. Testing

## 6.1 APK tampering and repackaging (BHIM only)

Expectations were committed before the analyzer was run.

| Case | Samples | Result |
|---|---|---|
| Original app | 4 | Signature verified, score 0, Low risk |
| Re-signed with a different key | 4 | High risk |
| File added, old signature kept | 3 | High risk |
| One central directory byte changed | 3 | High risk |

All 10 modified copies were rated High risk. APK-02 appeared on the 4 originals as a 0-point informational finding. Under a literal reading of the pre-registered "must not fire" condition those 4 rows fail; counting only rules that add points, they pass.

## 6.2 Chrome extension (manual)

| Test | Observed | Result |
|---|---|---|
| google.com | 0/100, Low risk | Pass |
| sbi-kyc-verify.example.com (HTTP) | 45/100, Suspicious | Pass |
| Current Tab button | Tab address loaded and scanned | Pass |
| Empty input | Asks for a URL | Pass |
| API stopped | "Could not reach" message | Pass |
| chrome:// page | Box stays empty, no crash | Pass |

# 7. Limitations

**URL detection**
- Recall on the frozen test was 12.7%. All detections in the random slice were raw IP addresses.
- The evaluation was offline, so domain age and redirect rules were not measured.
- A "Low risk" result does not mean a link is safe.

**APK analysis**
- The tampering and repackaging test covered BHIM only. Re-signed copies used v1 signatures.
- Detection of real malicious APKs was not evaluated.
- An invalid signature adds points only for apps with a pinned certificate.
- The verifier does not support MD5 signatures, which can cause a false "invalid signature" on old apps.
- The "Unverified" level cannot currently be reached.
- For a verified official app, a suspicious URL in the code adds no points.
- Google Pay, Axis Bank and one Kotak package have no pinned certificate.

**UPI and QR**
- UPI scenarios are synthetic and developer-written.
- QR decoding was not evaluated on real images.

**Privacy and operation**
- URL analysis sends a request to the submitted site, which can see the IP address of the machine running UPIShield.
- The dashboard accepts APKs up to 100 MB, while the API default is 300 MB.

# 8. Conclusion and Future Work

UPIShield gives explainable checks for links, payment requests and apps. In testing it produced few false alarms, but its URL rules missed most phishing, so pattern checks alone are not enough.

Future work:
- Add an optional live phishing feed lookup.
- Pin more official certificates and test more banking apps.
- Evaluate on malicious APKs and real QR images.
- Fix the MD5 handling, the invalid-signature scoring and the unreachable "Unverified" level.
- Add Hindi explanations.

# References

1. NPCI, UPI Safety Shield. https://npci.org.in/what-we-do/upi/upi-safety-shield
2. Department of Telecommunications, UPI Fraud Alert. https://www.sancharsaathi.gov.in/SancharSaathiDocuments/KeepYourselfAwareDocuments/UPIFraudAlert.pdf
