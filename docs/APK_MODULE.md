# APK Analysis Module (`engine/apk_analyzer.py`, `engine/apk_verifier.py`)

This document describes the static Android APK analysis module of UPIShield exactly as implemented at the current `HEAD`. Every statement cites the corresponding function and file.

---

## 1. APK Rules (`APK-01` to `APK-12`)

Rules are registered in `APK_RULES` (`engine/apk_analyzer.py`) and executed sequentially by `analyze_apk_metadata` (`engine/apk_analyzer.py`).

After each rule runs, `analyze_apk_metadata` (`engine/apk_analyzer.py`) checks whether `cert_status == "verified"` and `finding.rule_id in _VERIFIED_INFO_RULES` (`{"APK-03", "APK-08", "APK-09", "APK-11"}`). If both hold, the finding is rewritten via `model_copy` to `points=0`, `severity="info"`, and a neutral title from `_VERIFIED_INFO_TITLES` (or `"{finding.title} (informational)"` for `APK-11`).

| ID | Function (`engine/apk_analyzer.py`) | Points | Severity | Exact Trigger Condition | Informational (0 pts)? |
|---|---|---:|---|---|---|
| `APK-01` | `check_apk_brand_impersonation` | 35 | `high` | `meta.app_label` is non-empty, `meta.package_name` is not in `info["packages"]` for a brand in `data/brands.json`, and any keyword in `info["keywords"]` matches either `keyword in label_tokens` (alphanumeric tokens `[a-z0-9]+` of `meta.app_label.lower()`) or `len(keyword) >= 5 and keyword in label_lower`. | No. |
| `APK-02` | `check_apk_cert_mismatch` (uses `get_cert_verification_status`, `_lookup_brand_package`) | 60 or 0 | `high`, `low`, or `info` | **60 pts (`high`)**: `status == "signature_invalid"` with `brand_name is not None and expected_hashes`; OR `status == "mismatch"` (official package with pinned hashes, verified cert does not intersect `expected_hashes`).<br>**0 pts (`info`)**: `status == "signature_invalid"` with `brand_name is None` or `not expected_hashes` ("Signature does not verify"); OR `status == "verified"`.<br>**0 pts (`low`)**: `status == "unverifiable"` with `brand_name is not None` (either no reference hash in `brands.json` or signature verification unavailable/unsigned).<br>**`None`**: `brand_name is None` and `status != "signature_invalid"`. | Yes (0 pts): `verified`, `unverifiable` (for a known brand package), and `signature_invalid` (when package is unpinned/unknown). |
| `APK-03` | `check_apk_sms_permissions` | 15 (or 0) | `high` (or `info`) | Any of `_SMS_PERMISSIONS` (`android.permission.READ_SMS`, `RECEIVE_SMS`, `SEND_SMS`) is in `meta.permissions`. | Yes, in `analyze_apk_metadata` when `cert_status == "verified"`. |
| `APK-04` | `check_apk_accessibility_service` | 20 | `high` | `meta.has_accessibility_service` is `True` (set in `_detect_manifest_components` when any `<service>` in `AndroidManifest.xml` has `android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"` or `<intent-filter>/<action android:name="android.accessibilityservice.AccessibilityService"/>`). | No. |
| `APK-05` | `check_apk_device_admin` | 15 | `high` | `meta.has_device_admin` is `True` (set in `_detect_manifest_components` when any `<receiver>` in `AndroidManifest.xml` has `android:permission="android.permission.BIND_DEVICE_ADMIN"` or `<intent-filter>/<action android:name="android.app.action.DEVICE_ADMIN_ENABLED"/>`). | No. |
| `APK-06` | `check_apk_overlay_permission` | 10 | `medium` | `"android.permission.SYSTEM_ALERT_WINDOW"` is in `meta.permissions`. | No. |
| `APK-07` | `check_apk_install_packages` | 8 | `medium` | `"android.permission.REQUEST_INSTALL_PACKAGES"` is in `meta.permissions`. | No. |
| `APK-08` | `check_apk_contacts_call_log` | 8 (or 0) | `medium` (or `info`) | Any of `_CONTACTS_CALL_PERMISSIONS` (`android.permission.READ_CONTACTS`, `READ_CALL_LOG`) is in `meta.permissions`. | Yes, in `analyze_apk_metadata` when `cert_status == "verified"`. |
| `APK-09` | `check_apk_suspicious_strings` (uses `_find_suspicious_urls`) | 15 or 0 | `high` or `info` | Scans `meta.strings` (DEX `https?://` strings from `_extract_dex_urls`) matching `_URL_STR_PATTERN`, skipping format placeholders (`_FORMAT_PLACEHOLDER_PATTERN`), invalid `urlparse`, empty hosts, `_BENIGN_HTTP_HOSTS`, and hosts failing `_is_real_hostname`.<br>**15 pts (`high`)**: any URL contains `"api.telegram.org/bot"` (case-insensitive) OR has an IP host (`_parse_ip_host`) where `ip_obj.is_global` is `True` and `str(ip_obj)` is not in `_PUBLIC_DNS_RESOLVER_IPS`.<br>**0 pts (`info`)**: no high-risk URL, but at least one non-global or DNS-allowlisted IP URL (`has_info_ip`) or `http://` URL. | Yes: natively 0 pts for non-global/allowlisted IPs and plain `http://` URLs; also downgraded to 0 pts in `analyze_apk_metadata` when `cert_status == "verified"`. |
| `APK-10` | `check_apk_debug_or_unsigned` | 10 | `medium` | `not meta.is_signed or meta.is_debug_cert` (`is_signed` is `bool(effective_certs)` in `extract_apk_metadata`; `is_debug_cert` is `True` in `_extract_cert_info` if `"android debug"` appears in lowercased RFC 4514 subject or issuer of any extracted certificate). | No. |
| `APK-11` | `check_apk_excessive_dangerous_permissions` (uses `_get_other_dangerous_permissions`) | 0 | `info` | `len(dangerous) >= 6` (`DANGEROUS_PERMISSION_THRESHOLD`), where `dangerous` is `(_DANGEROUS_PERMISSIONS - _ALREADY_SCORED_PERMISSIONS) & set(meta.permissions)`. | Always informational (0 pts). |
| `APK-12` | `check_virustotal_hash` | 30 | `high` | `VT_API_KEY` env var and `meta.file_sha256` are non-empty; looks up `.vt_cache.json` (`DEFAULT_VT_CACHE_FILE`) or queries `GET https://www.virustotal.com/api/v3/files/{file_sha256}` (respecting `VT_MAX_PER_MINUTE = 4`, `VT_MAX_PER_DAY = 500`, `VT_TIMEOUT_SECONDS = 5.0`); triggers if `malicious >= 5` (`VT_MIN_FLAGGED_ENGINES`). | No. |

---

## 2. Certificate Verification

### 2.1 Outcomes and Impact on Findings, Score, and Level

`get_cert_verification_status` (`engine/apk_analyzer.py`) combines `_lookup_brand_package(meta.package_name)` with `meta.signature_verification_status` (from `verify_apk_signature` in `engine/apk_verifier.py`) to produce one of four statuses stored in `details["cert_verification"]`:

1. **`verified`**
   - **Condition**: `meta.signature_verification_status == "verified"`, `brand_name` is found in `brands.json` with non-empty `expected_hashes`, and `set(verified_cert_sha256_list or cert_sha256_list)` intersects `set(expected_hashes)` (`get_cert_verification_status`, `engine/apk_analyzer.py`).
   - **Effect**: `APK-02` emits a 0-point `"info"` finding (`check_apk_cert_mismatch`). In `analyze_apk_metadata`, any finding in `_VERIFIED_INFO_RULES` (`APK-03`, `APK-08`, `APK-09`, `APK-11`) is downgraded to 0 points and `"info"` severity, reducing the score accordingly (typically to `Low risk` unless other rules such as `APK-04`, `APK-05`, `APK-06`, `APK-07`, `APK-10`, or `APK-12` fire).

2. **`mismatch`**
   - **Condition**: `meta.signature_verification_status == "verified"`, `brand_name` is found with non-empty `expected_hashes`, and none of the verified signer cert SHA-256 hashes match `expected_hashes` (`get_cert_verification_status`, `engine/apk_analyzer.py`).
   - **Effect**: `APK-02` emits a **60-point `"high"`** finding (`check_apk_cert_mismatch`), which immediately places `score >= 60` and `level = "High risk"` via `score_findings` (`engine/scoring.py`).

3. **`signature_invalid`**
   - **Condition**: `meta.signature_verification_status == "invalid"` (`get_cert_verification_status`, `engine/apk_analyzer.py`).
   - **Effect**:
     - If `brand_name is not None and expected_hashes`: `APK-02` emits a **60-point `"high"`** finding (`check_apk_cert_mismatch`), resulting in `score >= 60` and `level = "High risk"`.
     - If `brand_name is None` or `not expected_hashes`: `APK-02` emits a **0-point `"info"`** finding ("Signature does not verify"), adding 0 to the score and leaving `level` determined solely by other rules.

4. **`unverifiable`**
   - **Condition**: `meta.signature_verification_status` is `"unverifiable"` or `"unsigned"`, OR `brand_name is None`, OR `not expected_hashes` (`get_cert_verification_status`, `engine/apk_analyzer.py`).
   - **Effect**:
     - If `brand_name is not None`: `APK-02` emits a **0-point `"low"`** finding (`check_apk_cert_mismatch`).
     - If `brand_name is None`: `APK-02` returns `None`.
     - Other rules (`APK-03`, `APK-08`, `APK-09`, `APK-11`) keep their normal points. `analyze_apk_metadata` also contains an `Unverified` level override for `cert_status == "unverifiable"` (see Section 3).

### 2.2 How v1 / v2 / v3 Signatures Are Verified

`verify_apk_signature` (`engine/apk_verifier.py`) checks schemes in strict precedence order **v3 -> v2 -> v1**, returning on the first scheme present:

1. **ZIP & Signing Block Parsing (`_find_eocd`, `_extract_signing_block_pairs` in `engine/apk_verifier.py`)**:
   - Locates the ZIP End of Central Directory (`PK\x05\x06`) and extracts Central Directory offset (`cd_offset`).
   - Checks for `"APK Sig Block 42"` immediately before `cd_offset`, validates header/footer block sizes, and parses `(pair_id, payload)` entries. Malformed ZIP/signing block structures return `status="invalid"`.
   - If `_APK_SIG_V3_BLOCK_ID` (`0xF05368C0`) is present, calls `_verify_v2_or_v3_block(..., "v3")`. Else if `_APK_SIG_V2_BLOCK_ID` (`0x7109871A`) is present, calls `_verify_v2_or_v3_block(..., "v2")`.

2. **v2 / v3 Verification (`_verify_v2_or_v3_block`, `_compute_chunked_digests`, `_verify_sig_bytes` in `engine/apk_verifier.py`)**:
   - Parses length-prefixed signers (reading and discarding `min_sdk`/`max_sdk` for v3), `signed_data`, `digests`, `certs`, `signatures`, and `public_key_bytes`.
   - Loads `public_key_bytes` and `certs[0]` (leaf X.509 certificate) and verifies `leaf_pub_der == public_key_bytes`.
   - Verifies each supported signature algorithm in `_SIG_ALGO_INFO` (RSA-PSS SHA-256/512, RSA-PKCS1v15 SHA-256/512, ECDSA SHA-256/512, DSA SHA-256) over `signed_data_bytes`.
   - Computes 1 MB chunked SHA-256/SHA-512 Merkle-style digests (`\xa5` + chunk length per chunk, `\x5a` + total chunks at top level) over: bytes before the signing block, the Central Directory, and the EOCD with its Central Directory offset patched to `signing_block_start`. Compares against the digest in `signed_data`.
   - Collects SHA-256 of `certs[0]` for each verified signer.

3. **v1 (JAR) Verification (`_verify_v1_jar`, `_parse_manifest_sections`, `_verify_cms_signature` in `engine/apk_verifier.py`)**:
   - Used when no APK Signing Block (v2/v3) is present.
   - Scans `META-INF/` for `.RSA`, `.DSA`, `.EC` files paired with matching `.SF` files. If none exist, returns `status="unsigned"`.
   - Checks `X-Android-APK-Signed` in `.SF` main headers; if `"2"` or `"3"` is listed, returns `status="invalid"` (stripped v2/v3 protection).
   - Verifies the PKCS#7/CMS `SignedData` block against `.SF` bytes (`_verify_cms_signature`): matches `SignerInfo` to a certificate (`issuer_and_serial_number` or single cert), checks `signed_attrs` message digest OID `1.2.840.113549.1.9.4` (replacing the IMPLICIT tag with DER `SET OF` `0x31` before signature verification), and verifies the signature using RSA-PKCS1v15, ECDSA, or DSA.
   - Verifies `MANIFEST.MF` digest (`SHA-256-Digest-Manifest`, `SHA-512-Digest-Manifest`, `SHA1-Digest-Manifest`, or `SHA-1-Digest-Manifest`) against `.SF`.
   - Verifies every non-directory, non-`META-INF/` ZIP entry against its digest in `MANIFEST.MF`.

### 2.3 Libraries Used and MD5withRSA Handling

- **`engine/apk_verifier.py`**:
  - Python stdlib: `zipfile`, `hashlib`, `struct`, `base64`.
  - `asn1crypto` (`cms`, `x509`): parsing PKCS#7/CMS `SignedData` and ASN.1 X.509 certificates for v1 signatures.
  - `cryptography` (`x509`, `hashes`, `serialization`, `InvalidSignature`, `dsa`, `ec`, `padding`, `rsa`): loading DER keys/certificates and verifying RSA-PSS, RSA-PKCS1v15, ECDSA, and DSA signatures.
- **`engine/apk_analyzer.py`**:
  - `androguard.core.apk.APK`: extracting package name, version, app label, manifest XML, permissions, DEX bytecode, and fallback certificate DER bytes (`_extract_cert_info`).
  - `loguru` (optional): disables `androguard` logging.
  - `cryptography.x509`: parsing DER certificates in `_extract_cert_info` to detect `"android debug"` in subject/issuer.
  - `httpx`, `python-dotenv` (`load_dotenv`): VirusTotal API lookup (`APK-12`).
  - Python stdlib: `hashlib`, `ipaddress`, `json`, `re`, `urllib.parse`.

**How MD5withRSA signatures are handled (`engine/apk_verifier.py`)**:
- In v1 (JAR) verification (`_verify_cms_signature`), `_HASH_BY_OID` only maps SHA-1 (`1.3.14.3.2.26`), SHA-256 (`2.16.840.1.101.3.4.2.1`), SHA-384 (`2.16.840.1.101.3.4.2.2`), and SHA-512 (`2.16.840.1.101.3.4.2.3`). MD5 (`1.2.840.113549.2.5`) is absent from `_HASH_BY_OID`.
- When `_verify_cms_signature` encounters an MD5withRSA `SignerInfo`, `_HASH_BY_OID.get(digest_oid)` returns `None`, so `_verify_cms_signature` skips the signer (`continue`) and returns `None`.
- `_verify_v1_jar` treats `cert_sha is None` as a failed CMS check and returns `SignatureVerificationResult(status="invalid", scheme="v1", reason="CMS signature verification failed for ...")` rather than `"unverifiable"`. (Additionally, `_verify_v1_jar` only checks SHA-256, SHA-512, and SHA-1 manifest/entry digest headers in `.SF` and `MANIFEST.MF`, not MD5 digests; and v2/v3 `_SIG_ALGO_INFO` only supports SHA-256 and SHA-512.)
- Consequently, an older v1 APK signed with MD5withRSA receives `signature_verification_status = "invalid"`, which `get_cert_verification_status` (`engine/apk_analyzer.py`) maps to `cert_verification = "signature_invalid"`.

---

## 3. Risk Levels, Thresholds, and `Unverified`

`RiskLevel` in `engine/models.py` defines four levels: `"Low risk"`, `"Unverified"`, `"Suspicious"`, and `"High risk"`.

`compute_score` and `get_risk_level` (`engine/scoring.py`) compute the base score and level:
- **Score**: `min(100, sum(max(0, f.points) for f in findings))` (`MAX_SCORE = 100`).
- **Low risk**: `0–29` (`LOW_RISK_MAX = 29`).
- **Suspicious**: `30–59` (`SUSPICIOUS_MAX = 59`).
- **High risk**: `60–100`.

**How `Unverified` is decided (`analyze_apk_metadata` in `engine/apk_analyzer.py`)**:
After `score_findings` returns `result`, `analyze_apk_metadata` checks:
```python
positive_rules = {f.rule_id for f in findings if f.points > 0}
if (
    result.level == "Suspicious"
    and cert_status == "unverifiable"
    and positive_rules
    and positive_rules <= _UNVERIFIED_PERMISSION_RULES
):
```
where `_UNVERIFIED_PERMISSION_RULES = {"APK-03", "APK-08", "APK-11"}`. When all four conditions hold, `level` is replaced with `"Unverified"` and `summary` is replaced with `"Publisher could not be verified. Permissions alone do not show an app is fake."` (the numeric `score` is unchanged).

**Why an app with `signature_invalid` can score 0**:
1. In `check_apk_cert_mismatch` (`engine/apk_analyzer.py`), when `status == "signature_invalid"`, the 60-point `"high"` finding is only emitted if `brand_name is not None and expected_hashes` (i.e. the package name is in `data/brands.json` and has at least one pinned reference hash).
2. For any unpinned or unknown package (`brand_name is None` or `not expected_hashes`), `check_apk_cert_mismatch` returns a `0`-point `"info"` finding (`"Signature does not verify"`).
3. Meanwhile, in `extract_apk_metadata` (`engine/apk_analyzer.py`), when `sig_result.status != "verified"`, `effective_certs` falls back to `cert_hashes` extracted by Androguard (`_extract_cert_info`), so `meta.is_signed = bool(effective_certs)` remains `True` and `APK-10` (`check_apk_debug_or_unsigned`) does not fire unless the certificate is a debug cert or Androguard found no certificates.
4. Therefore, if no other rules fire (or only 0-point informational rules like `APK-11` fire), `score_findings` (`engine/scoring.py`) computes `score = 0` and `level = "Low risk"` even though `details["cert_verification"] == "signature_invalid"` (including for valid older APKs signed with MD5withRSA or genuinely tampered non-pinned APKs).

---

## 4. `data/brands.json` for APK

`load_apk_brands_config` (`engine/apk_analyzer.py`) loads `data/brands.json` and normalizes `packages` and `keywords` to lowercase.

### 4.1 Packages and Reference Hashes (first 8 characters)

| Brand | Package Name | Reference Cert SHA-256 (first 8 chars) |
|---|---|---|
| PhonePe | `com.phonepe.app` | `5335bc49` |
| Google Pay | `com.google.android.apps.nbu.paisa.user` | *(none — empty list `[]`)* |
| Paytm | `net.one97.paytm` | `6cc26cfc` |
| BHIM | `in.org.npci.upiapp` | `dfc31887` |
| SBI | `com.sbi.lotusintouch` | `43577689` |
| HDFC Bank | `com.snapwork.hdfc` | `82b9061e` |
| ICICI Bank | `com.csam.icici.bank.imobile` | `c204492d` |
| ICICI Bank | `com.icicibank.pockets` | `af87c689` |
| Axis Bank | `com.axis.mobile` | *(none — empty list `[]`)* |
| Kotak Mahindra Bank | `com.msf.kbank.mobile` | *(none — empty list `[]`)* |
| Kotak Mahindra Bank | `com.kotak811mobilebankingapp.instantsavingsupiscanandpayrecharge` | `2d3326a8` |

### 4.2 Multiple Hashes per Package

- In `load_apk_brands_config` (`engine/apk_analyzer.py`), each package entry in `brands.json` may be either a `list[str]` (lowercased) or a single `str` (converted to `[hashes.lower()]` if non-empty, else `[]`).
- In `get_cert_verification_status` (`engine/apk_analyzer.py`), verification checks set intersection: `if actual & set(expected_hashes): return "verified", brand_name`. Any matching hash in the package's list verifies the APK.

---

## 5. Summary of Commits

- **`3d191db` ("APK cert verification, Unverified level, BHIM pinned")**:
  Added `"info"` severity and `"Unverified"` risk level (`engine/models.py`, `dashboard/app.py`). Added `get_cert_verification_status` (`engine/apk_analyzer.py`) to classify packages as `verified`, `mismatch`, or `unverifiable`; downgraded `APK-03`, `APK-08`, `APK-09`, and `APK-11` to 0-point informational findings when `verified`; and added the `Unverified` level override for `unverifiable` apps scoring `Suspicious` solely from those rules. Improved `_extract_cert_info` (v3.1 getter and Androguard 4.x `get_signature_names`/`get_certificate_der`), tightened `APK-09` URL filtering (format placeholders, hostname regex, more benign hosts), disabled `androguard` loguru output, and added `cert_verification` and `suspicious_urls` to `details`. Pinned BHIM's cert hash and added Kotak811's package name in `data/brands.json`. Raised the API upload limit default from 100 MB to 300 MB (`api/main.py`), added `apkcheck.py`, and added tests (`tests/test_apk_analyzer.py`, `tests/test_api.py`).

- **`8288065` ("APK-09 split, APK-11 informational, extend benign hosts")**:
  Split `APK-09` (`_find_suspicious_urls`, `check_apk_suspicious_strings` in `engine/apk_analyzer.py`) so Telegram bot URLs and global non-allowlisted raw IPs score 15 points (`high`), while non-routable/local IPs, `_PUBLIC_DNS_RESOLVER_IPS`, and plain `http://` links emit 0-point `info` findings; moved `127.0.0.1` out of `_BENIGN_HTTP_HOSTS` and added common benign hosts (`example.com`, `google.com`, `play.google.com`, `google-analytics.com`). Changed `APK-11` (`check_apk_excessive_dangerous_permissions`) from 10 points (`medium`) to 0 points (`info`). Added corresponding unit tests (`tests/test_apk_analyzer.py`).

- **`3c42b6b` ("APK-02: verify APK signatures (v1/v2/v3), add signature_invalid outcome")**:
  Added `engine/apk_verifier.py` (`verify_apk_signature`) to cryptographically verify v3, v2, and v1 (JAR) APK signatures instead of relying only on unverified certificate extraction. Integrated it into `extract_apk_metadata`, `get_cert_verification_status`, and `check_apk_cert_mismatch` (`engine/apk_analyzer.py`), introducing the `signature_invalid` outcome (60 points for pinned official packages, 0-point `info` otherwise) and `signature_scheme` in `details`. Pinned certificate SHA-256 hashes in `data/brands.json` for PhonePe, Paytm, SBI, HDFC, ICICI (iMobile and Pockets), and Kotak811 with `provenance` metadata. Added `eval/repack_eval.py` and unit tests (`tests/test_apk_analyzer.py`).

- **`f1123b9` ("Pre-register v2/v3 negative-case expectation (central directory byte flipped)")**:
  Added the `cdtamper_bhim` scenario to `eval/apk_repack_scenarios.csv`, expecting `High risk` when one byte of the ZIP central directory in official BHIM is altered while keeping the v2/v3 signing block intact.

---

## 6. Limitations and Surprising Behaviours

1. **`signature_invalid` scores 0 points on unpinned or unknown packages (`check_apk_cert_mismatch`, `engine/apk_analyzer.py`)**: If an APK fails cryptographic signature verification (`status == "signature_invalid"`), `check_apk_cert_mismatch` awards 60 points only when `brand_name is not None and expected_hashes`. For any other package (or an official package with an empty hash list), it returns a 0-point `"info"` finding ("Signature does not verify"), so a tampered APK with no other findings scores 0 (`Low risk`).
2. **`Unverified` override is unreachable with current rule points (`analyze_apk_metadata`, `engine/apk_analyzer.py`)**: `analyze_apk_metadata` requires `result.level == "Suspicious"` (score `>= 30`) and `positive_rules <= _UNVERIFIED_PERMISSION_RULES` (`{"APK-03", "APK-08", "APK-11"}`). Currently `APK-03` = 15, `APK-08` = 8, and `APK-11` = 0, giving a maximum sum of 23 (`Low risk`), so `result.level == "Suspicious"` can never be satisfied by those rules alone.
3. **Verified-publisher downgrade zeroes out high-risk `APK-09` URLs (`analyze_apk_metadata`, `engine/apk_analyzer.py`)**: `_VERIFIED_INFO_RULES` includes `"APK-09"`. When `cert_status == "verified"`, `analyze_apk_metadata` forces `APK-09` to `points=0, severity="info"` even if `check_apk_suspicious_strings` triggered on a Telegram bot API URL or a public raw IP endpoint (15 pts).
4. **Signature verification stops at the highest present scheme (`verify_apk_signature`, `engine/apk_verifier.py`)**: `verify_apk_signature` checks v3, then v2, then v1 and returns immediately on the first scheme present. If a v2 or v3 block is present, v1 (including `X-Android-APK-Signed`) is not checked; in `_verify_v2_or_v3_block`, v3 `min_sdk` and `max_sdk` fields are read and ignored.
5. **Tampered APKs can still report `is_signed=True` for `APK-10` (`extract_apk_metadata`, `engine/apk_analyzer.py`)**: When `verify_apk_signature` returns `"invalid"`, `extract_apk_metadata` falls back to `cert_hashes` from Androguard (`_extract_cert_info`) for `effective_certs`, so `is_signed = bool(effective_certs)` remains `True` and `APK-10` does not fire.
6. **Three official packages in `data/brands.json` lack reference hashes**: `com.google.android.apps.nbu.paisa.user` (Google Pay), `com.axis.mobile` (Axis Bank), and `com.msf.kbank.mobile` (Kotak Mahindra Bank) have empty hash lists (`[]`), so `APK-02` always classifies them as `"unverifiable"` (0 pts).
7. **API vs. Dashboard APK size limit mismatch**: `api/main.py` defaults to `DEFAULT_MAX_APK_MB = 300` (configurable via `MAX_APK_MB`), whereas `dashboard/app.py` hardcodes `MAX_APK_BYTES = 100 * 1024 * 1024` (100 MB).
8. **Silent `APK-12` skip on missing key, rate limit, or network error (`check_virustotal_hash`, `engine/apk_analyzer.py`)**: When `VT_API_KEY` is unset, the 4/min or 500/day quota is hit, or `httpx` raises an exception, `check_virustotal_hash` silently returns `None` without recording any note in `details` or `findings`.

---

## Could not verify

- Runtime execution results, test pass/fail status, and evaluation metrics on real, tampered, or repackaged APK files (no APKs, evaluations, or tests were executed per task constraints).
- Live VirusTotal API responses for `APK-12` (no network calls or tests were run).
- Whether the reference certificate hashes in `data/brands.json` match current Play Store releases beyond the `provenance` strings recorded in `data/brands.json`.
