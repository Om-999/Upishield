"""Static Android APK analyzer for UPIShield (never executes or installs APKs)."""

from dataclasses import dataclass, field
from functools import lru_cache
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Callable
from urllib.parse import urlparse

from androguard.core.apk import APK
from cryptography import x509
from dotenv import load_dotenv
import httpx

try:
    from loguru import logger as _loguru_logger

    _loguru_logger.disable("androguard")
except ImportError:
    pass

from engine.apk_verifier import verify_apk_signature
from engine.models import AnalysisResult, Finding
from engine.scoring import score_findings

load_dotenv()

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
BRANDS_FILE = DATA_DIR / "brands.json"
DEFAULT_VT_CACHE_FILE = Path(__file__).resolve().parent.parent / ".vt_cache.json"

VT_API_BASE = "https://www.virustotal.com/api/v3/files"
VT_MIN_FLAGGED_ENGINES = 5
VT_MAX_PER_MINUTE = 4
VT_MAX_PER_DAY = 500
VT_TIMEOUT_SECONDS = 5.0

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

_SMS_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
}

_CONTACTS_CALL_PERMISSIONS = {
    "android.permission.READ_CONTACTS",
    "android.permission.READ_CALL_LOG",
}

_DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.BODY_SENSORS",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
}
_ALREADY_SCORED_PERMISSIONS = (
    _SMS_PERMISSIONS
    | _CONTACTS_CALL_PERMISSIONS
    | {
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
    }
)
DANGEROUS_PERMISSION_THRESHOLD = 6

_BENIGN_HTTP_HOSTS = {
    "schemas.android.com",
    "www.android.com",
    "ns.adobe.com",
    "dashif.org",
    "schemas.microsoft.com",
    "www.w3.org",
    "w3.org",
    "schemas.xmlsoap.org",
    "xmlpull.org",
    "www.apache.org",
    "apache.org",
    "creativecommons.org",
    "purl.org",
    "localhost",
    "xml.org",
    "schema.org",
    "slf4j.org",
    "www.slf4j.org",
    "g.co",
    "goo.gl",
    "bit.ly",
    "acs.amazonaws.com",
    "example.com",
    "www.example.com",
    "google.com",
    "www.google.com",
    "play.google.com",
    "google-analytics.com",
    "www.google-analytics.com",
}

_PUBLIC_DNS_RESOLVER_IPS = {
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2620:fe::fe",
}

_FORMAT_PLACEHOLDER_PATTERN = re.compile(r"%(?:\d+\$)?[sdifuxXoOeEgGaAcbn%]")
_REAL_HOSTNAME_PATTERN = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}$"
)
_VERIFIED_INFO_RULES = {"APK-03", "APK-08", "APK-09", "APK-11"}
_UNVERIFIED_PERMISSION_RULES = {"APK-03", "APK-08", "APK-11"}
_VERIFIED_INFO_TITLES: dict[str, str] = {
    "APK-03": "Requests SMS permissions (informational)",
    "APK-08": "Requests contacts or call-log permissions (informational)",
    "APK-09": "Contains non-HTTPS links (informational)",
}

_URL_BYTES_PATTERN = re.compile(rb"https?://[^\x00-\x1f\x7f\"'<>\\\s]{4,200}")
_URL_STR_PATTERN = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)


@dataclass
class ApkMetadata:
    """Statically extracted metadata from an Android APK."""

    file_path: str
    file_sha256: str
    package_name: str
    version_name: str
    version_code: str
    app_label: str
    permissions: list[str] = field(default_factory=list)
    cert_sha256_list: list[str] = field(default_factory=list)
    is_signed: bool = False
    is_debug_cert: bool = False
    has_accessibility_service: bool = False
    has_device_admin: bool = False
    strings: list[str] = field(default_factory=list)
    signature_verification_status: str = "verified"
    signature_scheme: str | None = None
    verified_cert_sha256_list: list[str] = field(default_factory=list)


@lru_cache(maxsize=1)
def load_apk_brands_config() -> dict[str, dict[str, Any]]:
    """Load brand keywords, official packages, and expected cert hashes."""
    with BRANDS_FILE.open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    normalized: dict[str, dict[str, Any]] = {}
    for brand, info in data.items():
        packages: dict[str, list[str]] = {}
        for pkg, hashes in info.get("packages", {}).items():
            if isinstance(hashes, str):
                packages[pkg] = [hashes.lower()] if hashes else []
            else:
                packages[pkg] = [h.lower() for h in hashes]
        normalized[brand] = {
            "packages": packages,
            "keywords": [kw.lower() for kw in info.get("keywords", [])],
        }
    return normalized


def _compute_file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a file in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest().lower()


def _extract_cert_info(apk: APK) -> tuple[list[str], bool]:
    """Extract signing certificate SHA-256 hashes and debug-cert status."""
    der_certs: list[bytes] = []
    for getter_name in (
        "get_certificates_der_v31",
        "get_certificates_der_v3",
        "get_certificates_der_v2",
        "get_certificates_der_v1",
    ):
        getter = getattr(apk, getter_name, None)
        if callable(getter):
            try:
                found = getter() or []
                der_certs.extend(found)
            except Exception:
                continue

    # Androguard 4.x exposes v1 certificates via get_signature_names() + get_certificate_der().
    get_sig_names = getattr(apk, "get_signature_names", None)
    get_cert_der = getattr(apk, "get_certificate_der", None)
    if callable(get_sig_names) and callable(get_cert_der):
        try:
            for sig_name in get_sig_names() or []:
                der = get_cert_der(sig_name)
                if der:
                    der_certs.append(der)
        except Exception:
            pass

    hashes: list[str] = []
    is_debug = False
    seen: set[str] = set()

    for der in der_certs:
        cert_hash = hashlib.sha256(der).hexdigest().lower()
        if cert_hash not in seen:
            seen.add(cert_hash)
            hashes.append(cert_hash)
        try:
            cert = x509.load_der_x509_certificate(der)
            subject_str = cert.subject.rfc4514_string().lower()
            issuer_str = cert.issuer.rfc4514_string().lower()
            if "android debug" in subject_str or "android debug" in issuer_str:
                is_debug = True
        except Exception:
            continue

    return hashes, is_debug


def _detect_manifest_components(apk: APK) -> tuple[bool, bool]:
    """Check AndroidManifest XML for AccessibilityService and DeviceAdmin."""
    has_accessibility = False
    has_device_admin = False

    try:
        manifest = apk.get_android_manifest_xml()
    except Exception:
        return False, False

    if manifest is None:
        return False, False

    for service in manifest.findall(".//service"):
        perm = service.attrib.get(f"{_ANDROID_NS}permission", "")
        if perm == "android.permission.BIND_ACCESSIBILITY_SERVICE":
            has_accessibility = True
        for action in service.findall(".//intent-filter/action"):
            if (
                action.attrib.get(f"{_ANDROID_NS}name")
                == "android.accessibilityservice.AccessibilityService"
            ):
                has_accessibility = True

    for receiver in manifest.findall(".//receiver"):
        perm = receiver.attrib.get(f"{_ANDROID_NS}permission", "")
        if perm == "android.permission.BIND_DEVICE_ADMIN":
            has_device_admin = True
        for action in receiver.findall(".//intent-filter/action"):
            if (
                action.attrib.get(f"{_ANDROID_NS}name")
                == "android.app.action.DEVICE_ADMIN_ENABLED"
            ):
                has_device_admin = True

    return has_accessibility, has_device_admin


def _extract_dex_urls(apk: APK) -> list[str]:
    """Extract hardcoded HTTP(S) URLs from DEX bytecode without executing it."""
    urls: list[str] = []
    seen: set[str] = set()
    try:
        dex_list = apk.get_all_dex() or []
    except Exception:
        return urls

    for dex_bytes in dex_list:
        for match in _URL_BYTES_PATTERN.findall(dex_bytes):
            decoded = match.decode("utf-8", errors="ignore")
            if decoded not in seen:
                seen.add(decoded)
                urls.append(decoded)
    return urls


def extract_apk_metadata(apk_path: str | Path) -> ApkMetadata:
    """Statically parse an APK file using androguard without running it."""
    path = Path(apk_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path}")

    file_sha256 = _compute_file_sha256(path)
    apk = APK(str(path))
    sig_result = verify_apk_signature(path)

    cert_hashes, is_debug = _extract_cert_info(apk)
    effective_certs = (
        sig_result.signer_cert_sha256_list
        if sig_result.status == "verified" and sig_result.signer_cert_sha256_list
        else cert_hashes
    )
    has_accessibility, has_device_admin = _detect_manifest_components(apk)
    permissions = sorted(set(apk.get_permissions() or []))
    strings = _extract_dex_urls(apk)

    return ApkMetadata(
        file_path=str(path),
        file_sha256=file_sha256,
        package_name=(apk.get_package() or "").strip(),
        version_name=str(apk.get_androidversion_name() or ""),
        version_code=str(apk.get_androidversion_code() or ""),
        app_label=(apk.get_app_name() or "").strip(),
        permissions=permissions,
        cert_sha256_list=effective_certs,
        is_signed=bool(effective_certs),
        is_debug_cert=is_debug,
        has_accessibility_service=has_accessibility,
        has_device_admin=has_device_admin,
        strings=strings,
        signature_verification_status=sig_result.status,
        signature_scheme=sig_result.scheme,
        verified_cert_sha256_list=sig_result.signer_cert_sha256_list,
    )


def check_apk_brand_impersonation(meta: ApkMetadata) -> Finding | None:
    """APK-01: App label contains a known brand name but package is unofficial."""
    if not meta.app_label:
        return None

    brands = load_apk_brands_config()
    label_lower = meta.app_label.lower()
    label_tokens = set(re.findall(r"[a-z0-9]+", label_lower))

    for brand_name, info in brands.items():
        official_packages = set(info["packages"].keys())
        if meta.package_name in official_packages:
            continue
        for keyword in info["keywords"]:
            matched = keyword in label_tokens or (
                len(keyword) >= 5 and keyword in label_lower
            )
            if matched:
                return Finding(
                    rule_id="APK-01",
                    title=f"Fake app using the {brand_name} name",
                    severity="high",
                    points=35,
                    explanation=(
                        f"This app calls itself '{meta.app_label}', but its package "
                        f"ID ({meta.package_name or 'unknown'}) is not the official "
                        f"{brand_name} app."
                    ),
                )
    return None


def _lookup_brand_package(
    package_name: str,
) -> tuple[str | None, list[str]]:
    if not package_name:
        return None, []
    brands = load_apk_brands_config()
    for brand_name, info in brands.items():
        if package_name in info["packages"]:
            return brand_name, info["packages"][package_name]
    return None, []


def get_cert_verification_status(meta: ApkMetadata) -> tuple[str, str | None]:
    """Return (status, brand_name): verified, mismatch, signature_invalid, or unverifiable."""
    brand_name, expected_hashes = _lookup_brand_package(meta.package_name)

    if meta.signature_verification_status == "invalid":
        return "signature_invalid", brand_name
    if meta.signature_verification_status in {"unverifiable", "unsigned"}:
        return "unverifiable", brand_name
    if brand_name is None or not expected_hashes:
        return "unverifiable", brand_name

    certs_for_pin = meta.verified_cert_sha256_list or meta.cert_sha256_list
    actual = {h.lower() for h in certs_for_pin}
    if actual & set(expected_hashes):
        return "verified", brand_name
    return "mismatch", brand_name


def check_apk_cert_mismatch(meta: ApkMetadata) -> Finding | None:
    """APK-02: Cryptographic signature verification + pin comparison."""
    status, brand_name = get_cert_verification_status(meta)
    _, expected_hashes = _lookup_brand_package(meta.package_name)

    if status == "signature_invalid":
        if brand_name is not None and expected_hashes:
            return Finding(
                rule_id="APK-02",
                title=f"Invalid {brand_name} signature (APK may have been modified)",
                severity="high",
                points=60,
                explanation=(
                    f"This app claims to be {brand_name}, but its digital signature "
                    "is invalid. The APK file may have been modified or tampered with."
                ),
            )
        return Finding(
            rule_id="APK-02",
            title="Signature does not verify",
            severity="info",
            points=0,
            explanation=(
                "The APK's digital signature did not pass cryptographic verification."
            ),
        )

    if brand_name is None:
        return None

    if status == "verified":
        return Finding(
            rule_id="APK-02",
            title=f"Verified {brand_name} signing certificate",
            severity="info",
            points=0,
            explanation=(
                f"This app uses the official {brand_name} package name and its "
                "verified signing certificate matches the known official fingerprint."
            ),
        )

    if status == "mismatch":
        return Finding(
            rule_id="APK-02",
            title=f"App claims to be {brand_name} but is signed by a different key",
            severity="high",
            points=60,
            explanation=(
                f"This app uses the official {brand_name} package name, "
                "but its digital signature does not match the real app. "
                "It may be a modified or fake copy."
            ),
        )

    title = (
        "Cannot verify signing certificate (no reference hash available)"
        if not expected_hashes
        else "Cannot verify signing certificate (signature verification unavailable)"
    )
    explanation = (
        f"This app uses the official {brand_name} package name, "
        "but no reference signing certificate hash is available to verify it."
        if not expected_hashes
        else f"This app uses the official {brand_name} package name, "
        "but its signature scheme could not be verified in this environment."
    )
    return Finding(
        rule_id="APK-02",
        title=title,
        severity="low",
        points=0,
        explanation=explanation,
    )


def check_apk_sms_permissions(meta: ApkMetadata) -> Finding | None:
    """APK-03: Detect SMS read/receive/send permissions (OTP interception)."""
    found = sorted(_SMS_PERMISSIONS & set(meta.permissions))
    if found:
        return Finding(
            rule_id="APK-03",
            title="Can read or send your SMS messages",
            severity="high",
            points=15,
            explanation=(
                "This app asks for permission to read or send SMS messages, "
                "which scam apps use to steal bank OTPs."
            ),
        )
    return None


def check_apk_accessibility_service(meta: ApkMetadata) -> Finding | None:
    """APK-04: Detect declared Accessibility Service."""
    if meta.has_accessibility_service:
        return Finding(
            rule_id="APK-04",
            title="Uses Accessibility Service (can control your screen)",
            severity="high",
            points=20,
            explanation=(
                "This app declares an Accessibility Service, which can read "
                "what is on your screen and tap buttons without your consent."
            ),
        )
    return None


def check_apk_device_admin(meta: ApkMetadata) -> Finding | None:
    """APK-05: Detect declared Device Admin receiver."""
    if meta.has_device_admin:
        return Finding(
            rule_id="APK-05",
            title="Asks for Device Admin control",
            severity="high",
            points=15,
            explanation=(
                "This app declares a Device Admin receiver, which can lock "
                "your phone or make the app harder to uninstall."
            ),
        )
    return None


def check_apk_overlay_permission(meta: ApkMetadata) -> Finding | None:
    """APK-06: Detect SYSTEM_ALERT_WINDOW (draw over other apps)."""
    if "android.permission.SYSTEM_ALERT_WINDOW" in meta.permissions:
        return Finding(
            rule_id="APK-06",
            title="Can draw over other apps",
            severity="medium",
            points=10,
            explanation=(
                "This app can display popups or fake screens on top of your "
                "banking or UPI apps to steal PINs or passwords."
            ),
        )
    return None


def check_apk_install_packages(meta: ApkMetadata) -> Finding | None:
    """APK-07: Detect REQUEST_INSTALL_PACKAGES permission."""
    if "android.permission.REQUEST_INSTALL_PACKAGES" in meta.permissions:
        return Finding(
            rule_id="APK-07",
            title="Can install other apps on your phone",
            severity="medium",
            points=8,
            explanation=(
                "This app asks for permission to install other APK files, "
                "which dropper malware uses to install extra scam apps."
            ),
        )
    return None


def check_apk_contacts_call_log(meta: ApkMetadata) -> Finding | None:
    """APK-08: Detect READ_CONTACTS or READ_CALL_LOG permissions."""
    if _CONTACTS_CALL_PERMISSIONS & set(meta.permissions):
        return Finding(
            rule_id="APK-08",
            title="Can read your contacts or call history",
            severity="medium",
            points=8,
            explanation=(
                "This app asks to read your contacts or call log, which scam "
                "and loan apps use for harassment or targeting."
            ),
        )
    return None


def _parse_ip_host(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return None


def _is_ip_host(hostname: str) -> bool:
    return _parse_ip_host(hostname) is not None


def _is_real_hostname(hostname: str) -> bool:
    return _is_ip_host(hostname) or bool(_REAL_HOSTNAME_PATTERN.match(hostname))


def _find_suspicious_urls(
    meta: ApkMetadata,
) -> tuple[list[str], list[str], bool, bool]:
    """Return (reasons, matched_urls, has_high_risk, has_info_ip) for APK-09."""
    reasons: list[str] = []
    matched_urls: list[str] = []
    seen_urls: set[str] = set()
    has_high_risk = False
    has_info_ip = False

    for text in meta.strings:
        for url in _URL_STR_PATTERN.findall(text):
            if _FORMAT_PLACEHOLDER_PATTERN.search(url):
                continue
            try:
                parsed = urlparse(url)
                host = (parsed.hostname or "").lower()
            except ValueError:
                continue
            if not host or host in _BENIGN_HTTP_HOSTS or not _is_real_hostname(host):
                continue

            reason: str | None = None
            ip_obj = _parse_ip_host(host)
            if "api.telegram.org/bot" in url.lower():
                reason = "Telegram bot API URL"
                has_high_risk = True
            elif ip_obj is not None:
                normalized_ip = str(ip_obj)
                if ip_obj.is_global and normalized_ip not in _PUBLIC_DNS_RESOLVER_IPS:
                    reason = f"raw IP endpoint ({normalized_ip})"
                    has_high_risk = True
                else:
                    reason = f"internal/allowlisted IP endpoint ({normalized_ip})"
                    has_info_ip = True
            elif parsed.scheme.lower() == "http":
                reason = f"unencrypted HTTP endpoint ({host})"

            if reason is not None:
                reasons.append(reason)
                if url not in seen_urls:
                    seen_urls.add(url)
                    matched_urls.append(url)

    return list(dict.fromkeys(reasons)), matched_urls, has_high_risk, has_info_ip


def check_apk_suspicious_strings(meta: ApkMetadata) -> Finding | None:
    """APK-09: Flag Telegram/public-IP URLs (15 pts) or local-IP/HTTP links (0 pts info)."""
    unique_reasons, _, has_high_risk, has_info_ip = _find_suspicious_urls(meta)
    if not unique_reasons:
        return None

    if has_high_risk:
        return Finding(
            rule_id="APK-09",
            title="Contains hard-coded IP or Telegram bot URLs",
            severity="high",
            points=15,
            explanation=(
                f"This app contains suspicious hardcoded endpoints "
                f"({', '.join(unique_reasons[:3])}), often used by malware to "
                "send stolen data."
            ),
        )

    info_title = (
        "Contains internal/non-routable IP URLs (informational)"
        if has_info_ip
        else "Contains non-HTTPS links (informational)"
    )
    return Finding(
        rule_id="APK-09",
        title=info_title,
        severity="info",
        points=0,
        explanation=(
            f"This app contains informational endpoints "
            f"({', '.join(unique_reasons[:3])})."
        ),
    )


def check_apk_debug_or_unsigned(meta: ApkMetadata) -> Finding | None:
    """APK-10: Detect unsigned APKs or APKs signed with a debug certificate."""
    if not meta.is_signed or meta.is_debug_cert:
        detail = "not digitally signed" if not meta.is_signed else "signed with a test/debug certificate"
        return Finding(
            rule_id="APK-10",
            title="Missing or test-only app signature",
            severity="medium",
            points=10,
            explanation=(
                f"This app is {detail}. Legitimate banking and payment apps "
                "are never released this way."
            ),
        )
    return None


def _get_other_dangerous_permissions(meta: ApkMetadata) -> list[str]:
    """Return dangerous-group permissions excluding those already scored individually."""
    return sorted(
        (_DANGEROUS_PERMISSIONS - _ALREADY_SCORED_PERMISSIONS) & set(meta.permissions)
    )


def check_apk_excessive_dangerous_permissions(meta: ApkMetadata) -> Finding | None:
    """APK-11: Informational note when 6 or more other dangerous-group permissions are requested."""
    dangerous = _get_other_dangerous_permissions(meta)
    if len(dangerous) >= DANGEROUS_PERMISSION_THRESHOLD:
        return Finding(
            rule_id="APK-11",
            title=f"Requests {len(dangerous)} sensitive permissions (informational)",
            severity="info",
            points=0,
            explanation=(
                f"This app asks for {len(dangerous)} sensitive permissions "
                "(such as location, camera, microphone, or storage)."
            ),
        )
    return None


def _load_vt_cache(cache_file: Path) -> dict[str, Any]:
    if not cache_file.is_file():
        return {"results": {}, "timestamps": []}
    try:
        with cache_file.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            data.setdefault("results", {})
            data.setdefault("timestamps", [])
            return data
    except Exception:
        pass
    return {"results": {}, "timestamps": []}


def _save_vt_cache(cache_file: Path, cache: dict[str, Any]) -> None:
    try:
        with cache_file.open("w", encoding="utf-8") as handle:
            json.dump(cache, handle, indent=2)
    except Exception:
        pass


def check_virustotal_hash(
    meta: ApkMetadata,
    cache_file: Path = DEFAULT_VT_CACHE_FILE,
) -> Finding | None:
    """APK-12: Optional VirusTotal SHA-256 hash lookup (never uploads the APK)."""
    api_key = os.getenv("VT_API_KEY", "").strip()
    if not api_key or not meta.file_sha256:
        return None

    cache = _load_vt_cache(cache_file)
    cached_entry = cache["results"].get(meta.file_sha256)

    if cached_entry is None:
        now = time.time()
        timestamps = [ts for ts in cache["timestamps"] if now - ts < 86400]
        recent_minute = [ts for ts in timestamps if now - ts < 60]
        if len(recent_minute) >= VT_MAX_PER_MINUTE or len(timestamps) >= VT_MAX_PER_DAY:
            return None

        try:
            with httpx.Client(timeout=VT_TIMEOUT_SECONDS) as client:
                response = client.get(
                    f"{VT_API_BASE}/{meta.file_sha256}",
                    headers={"x-apikey": api_key},
                )
            timestamps.append(now)
            cache["timestamps"] = timestamps

            if response.status_code == 200:
                payload = response.json()
                stats = (
                    payload.get("data", {})
                    .get("attributes", {})
                    .get("last_analysis_stats", {})
                )
                cached_entry = {"malicious": int(stats.get("malicious", 0))}
                cache["results"][meta.file_sha256] = cached_entry
            elif response.status_code == 404:
                cached_entry = {"malicious": 0}
                cache["results"][meta.file_sha256] = cached_entry
            _save_vt_cache(cache_file, cache)
        except Exception:
            return None

    malicious_count = int((cached_entry or {}).get("malicious", 0))
    if malicious_count >= VT_MIN_FLAGGED_ENGINES:
        return Finding(
            rule_id="APK-12",
            title="Flagged as malware by security scanners",
            severity="high",
            points=30,
            explanation=(
                f"VirusTotal security scanners ({malicious_count} engines) "
                "have flagged this file hash as malicious."
            ),
        )
    return None


APK_RULES: list[Callable[[ApkMetadata], Finding | None]] = [
    check_apk_brand_impersonation,
    check_apk_cert_mismatch,
    check_apk_sms_permissions,
    check_apk_accessibility_service,
    check_apk_device_admin,
    check_apk_overlay_permission,
    check_apk_install_packages,
    check_apk_contacts_call_log,
    check_apk_suspicious_strings,
    check_apk_debug_or_unsigned,
    check_apk_excessive_dangerous_permissions,
    check_virustotal_hash,
]


def analyze_apk_metadata(meta: ApkMetadata) -> AnalysisResult:
    """Run all static APK rules against extracted metadata."""
    cert_status, _ = get_cert_verification_status(meta)
    findings: list[Finding] = []
    for rule in APK_RULES:
        finding = rule(meta)
        if finding is not None:
            if cert_status == "verified" and finding.rule_id in _VERIFIED_INFO_RULES:
                neutral_title = _VERIFIED_INFO_TITLES.get(
                    finding.rule_id, f"{finding.title} (informational)"
                )
                finding = finding.model_copy(
                    update={"points": 0, "severity": "info", "title": neutral_title}
                )
            findings.append(finding)

    _, suspicious_urls, _, _ = _find_suspicious_urls(meta)
    dangerous_permissions = _get_other_dangerous_permissions(meta)
    details: dict[str, Any] = {
        "package_name": meta.package_name,
        "version": meta.version_name,
        "version_code": meta.version_code,
        "app_label": meta.app_label,
        "file_sha256": meta.file_sha256,
        "signing_cert_sha256": meta.cert_sha256_list[0] if meta.cert_sha256_list else None,
        "signing_certs_sha256": meta.cert_sha256_list,
        "cert_verification": cert_status,
        "signature_scheme": meta.signature_scheme,
        "permissions": meta.permissions,
        "dangerous_permission_count": len(dangerous_permissions),
        "suspicious_urls": suspicious_urls,
    }

    result = score_findings(
        target_type="apk",
        target=meta.package_name or Path(meta.file_path).name,
        findings=findings,
        details=details,
    )

    positive_rules = {f.rule_id for f in findings if f.points > 0}
    if (
        result.level == "Suspicious"
        and cert_status == "unverifiable"
        and positive_rules
        and positive_rules <= _UNVERIFIED_PERMISSION_RULES
    ):
        result = result.model_copy(
            update={
                "level": "Unverified",
                "summary": (
                    "Publisher could not be verified. "
                    "Permissions alone do not show an app is fake."
                ),
            }
        )

    return result


def analyze_apk(apk_path: str | Path) -> AnalysisResult:
    """Statically analyze an Android APK file and return an AnalysisResult."""
    meta = extract_apk_metadata(apk_path)
    return analyze_apk_metadata(meta)
