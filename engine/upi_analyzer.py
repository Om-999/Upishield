"""Static UPI payment URI analyzer for UPIShield."""

from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
import re
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from engine.models import AnalysisResult, Finding
from engine.scoring import score_findings
from engine.url_analyzer import (
    analyze_url,
    load_brands_config,
    load_keywords_config,
)

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
UPI_HANDLES_FILE = DATA_DIR / "upi_handles.json"

HIGH_AMOUNT_THRESHOLD = 10_000.0
_VPA_PATTERN = re.compile(r"^[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}$")
_URL_IN_TEXT_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

_AUTHORITY_KEYWORDS = {
    "refund",
    "cashback",
    "support",
    "helpline",
    "customercare",
    "customer",
    "care",
    "bank",
    "rbi",
    "npci",
    "govt",
    "government",
    "kyc",
    "reward",
    "rewards",
    "prize",
    "official",
    "tax",
    "lottery",
}

_URGENCY_NOTE_WORDS = {
    "urgent",
    "immediately",
    "refund",
    "cashback",
    "reward",
    "rewards",
    "prize",
    "bonus",
    "claim",
    "receive",
    "kyc",
    "verify",
    "blocked",
    "expire",
    "expired",
    "win",
    "lottery",
}


@dataclass(frozen=True)
class ParsedUpi:
    """Normalized UPI payment parameters."""

    raw_uri: str
    pa: str
    vpa_local: str
    vpa_handle: str
    pn: str
    am_raw: str
    amount: float | None
    cu: str
    tn: str
    mc: str
    tr: str
    url: str
    duplicate_critical_params: tuple[str, ...] = ()


@lru_cache(maxsize=1)
def load_upi_handles() -> dict[str, str]:
    """Load known UPI PSP handles mapped to provider names."""
    with UPI_HANDLES_FILE.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return {k.lower().lstrip("@"): str(v) for k, v in data.items()}


def parse_upi_uri(upi_uri: str) -> ParsedUpi:
    """Parse a upi://pay?... URI into structured fields."""
    raw_uri = upi_uri.strip()
    if not raw_uri:
        raise ValueError("UPI URI cannot be empty.")

    parsed = urlparse(raw_uri)
    if parsed.scheme.lower() != "upi":
        raise ValueError("URI must use the upi:// scheme.")

    params = parse_qs(parsed.query, keep_blank_values=True)

    def _get(key: str) -> str:
        values = params.get(key, [""])
        return values[0].strip() if values else ""

    pa = _get("pa")
    vpa_local = ""
    vpa_handle = ""
    if "@" in pa:
        parts = pa.split("@", 1)
        vpa_local = parts[0].strip().lower()
        vpa_handle = parts[1].strip().lower()

    am_raw = _get("am")
    amount: float | None = None
    if am_raw:
        try:
            amount = float(am_raw)
        except ValueError:
            amount = None

    duplicate_critical_params: list[str] = []
    for key in ("pa", "am", "cu"):
        raw_values = params.get(key, [])
        if len(raw_values) > 1:
            normalized = [
                v.strip().lower() if key in {"pa", "cu"} else v.strip()
                for v in raw_values
            ]
            if len(set(normalized)) > 1:
                duplicate_critical_params.append(key)

    return ParsedUpi(
        raw_uri=raw_uri,
        pa=pa,
        vpa_local=vpa_local,
        vpa_handle=vpa_handle,
        pn=_get("pn"),
        am_raw=am_raw,
        amount=amount,
        cu=_get("cu"),
        tn=_get("tn"),
        mc=_get("mc"),
        tr=_get("tr"),
        url=_get("url"),
        duplicate_critical_params=tuple(duplicate_critical_params),
    )


def check_upi_always_warning(_: ParsedUpi) -> Finding:
    """UPI-00: Always-shown safety reminder about UPI collect/QR payments."""
    return Finding(
        rule_id="UPI-00",
        title="UPI safety reminder",
        severity="low",
        points=0,
        explanation=(
            "Scanning a UPI QR or approving a request only sends money out. "
            "You never need to scan or enter your PIN to receive money."
        ),
    )


def check_invalid_vpa(parsed: ParsedUpi) -> Finding | None:
    """UPI-01: Detect missing or malformed VPA (name@handle)."""
    if not parsed.pa or not _VPA_PATTERN.match(parsed.pa):
        return Finding(
            rule_id="UPI-01",
            title="Invalid or missing UPI ID",
            severity="high",
            points=20,
            explanation=(
                "The UPI ID in this request is missing or formatted incorrectly, "
                "which is a common sign of a tampered or fake payment link."
            ),
        )
    return None


def check_unknown_psp_handle(parsed: ParsedUpi) -> Finding | None:
    """UPI-02: Flag UPI handles not found in known Indian PSP handles."""
    if not parsed.vpa_handle:
        return None

    known_handles = load_upi_handles()
    if parsed.vpa_handle not in known_handles:
        return Finding(
            rule_id="UPI-02",
            title="Unknown UPI bank/app handle",
            severity="medium",
            points=15,
            explanation=(
                f"The UPI handle '@{parsed.vpa_handle}' is not a recognized "
                "Indian bank or payment app handle."
            ),
        )
    return None


def _looks_like_personal_vpa(vpa_local: str) -> bool:
    """Return True if the VPA local part is mostly digits (e.g. a phone number)."""
    alnum = [ch for ch in vpa_local if ch.isalnum()]
    if not alnum:
        return False
    digit_count = sum(1 for ch in alnum if ch.isdigit())
    return digit_count >= 6 and (digit_count / len(alnum)) >= 0.6


def check_brand_impersonation_personal_vpa(parsed: ParsedUpi) -> Finding | None:
    """UPI-03: Payee name claims brand/authority while VPA looks personal."""
    if not parsed.pn or not parsed.vpa_local:
        return None
    if not _looks_like_personal_vpa(parsed.vpa_local):
        return None

    brands = load_brands_config()
    brand_keywords = {
        kw for info in brands.values() for kw in info["keywords"]
    }
    suspicious_words = _AUTHORITY_KEYWORDS | brand_keywords

    payee_tokens = set(re.findall(r"[a-z0-9]+", parsed.pn.lower()))
    if payee_tokens & suspicious_words:
        return Finding(
            rule_id="UPI-03",
            title="Official-sounding name with a personal UPI ID",
            severity="high",
            points=30,
            explanation=(
                f"The payee name '{parsed.pn}' sounds like a company, bank, or "
                "refund desk, but the UPI ID looks like a personal mobile number."
            ),
        )
    return None


def check_prefilled_amount_with_urgency(parsed: ParsedUpi) -> Finding | None:
    """UPI-04: Pre-filled amount combined with urgency/refund/reward note."""
    if parsed.amount is None or parsed.amount <= 0 or not parsed.tn:
        return None

    scam_keywords = set(load_keywords_config()["scam_keywords"])
    trigger_words = _URGENCY_NOTE_WORDS | scam_keywords
    note_tokens = set(re.findall(r"[a-z0-9]+", parsed.tn.lower()))

    if note_tokens & trigger_words:
        return Finding(
            rule_id="UPI-04",
            title="Pre-filled amount with a lure or urgent message",
            severity="high",
            points=20,
            explanation=(
                "This payment request already fills in an amount and uses "
                "words like refund, reward, or urgent to trick you into paying."
            ),
        )
    return None


def check_high_amount(parsed: ParsedUpi) -> Finding | None:
    """UPI-05: Flag payment requests of ₹10,000 or more."""
    if parsed.amount is not None and parsed.amount >= HIGH_AMOUNT_THRESHOLD:
        return Finding(
            rule_id="UPI-05",
            title="High payment amount (₹10,000 or more)",
            severity="medium",
            points=10,
            explanation=(
                f"This request asks for ₹{parsed.amount:,.2f}. Double-check the "
                "recipient before approving a large transfer."
            ),
        )
    return None


def check_non_inr_currency(parsed: ParsedUpi) -> Finding | None:
    """UPI-07: Flag currency codes other than INR."""
    if parsed.cu and parsed.cu.upper() != "INR":
        return Finding(
            rule_id="UPI-07",
            title="Unusual non-INR currency",
            severity="medium",
            points=15,
            explanation=(
                f"This UPI request specifies '{parsed.cu.upper()}' instead of "
                "Indian Rupees (INR), which is unusual for standard UPI payments."
            ),
        )
    return None


def check_duplicate_critical_params(parsed: ParsedUpi) -> Finding | None:
    """UPI-08: Flag conflicting duplicate critical parameters (pa, am, cu)."""
    if parsed.duplicate_critical_params:
        return Finding(
            rule_id="UPI-08",
            title="Conflicting duplicate payment parameters",
            severity="high",
            points=30,
            explanation=(
                "This payment link lists the same field twice with different values. "
                "Different apps may pay different accounts or amounts."
            ),
        )
    return None


UPI_RULES: list[Callable[[ParsedUpi], Finding | None]] = [
    check_upi_always_warning,
    check_invalid_vpa,
    check_unknown_psp_handle,
    check_brand_impersonation_personal_vpa,
    check_prefilled_amount_with_urgency,
    check_high_amount,
    check_non_inr_currency,
    check_duplicate_critical_params,
]


def _extract_embedded_urls(parsed: ParsedUpi) -> list[str]:
    """Collect unique HTTP(S) URLs from the UPI url parameter and note."""
    urls: list[str] = []
    if parsed.url:
        urls.append(parsed.url)
    if parsed.tn:
        urls.extend(_URL_IN_TEXT_PATTERN.findall(parsed.tn))

    seen: set[str] = set()
    unique: list[str] = []
    for item in urls:
        cleaned = item.rstrip(".,)")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            unique.append(cleaned)
    return unique


def analyze_upi(upi_uri: str) -> AnalysisResult:
    """Analyze a UPI payment URI and return a scored AnalysisResult."""
    parsed = parse_upi_uri(upi_uri)

    findings: list[Finding] = []
    for rule in UPI_RULES:
        finding = rule(parsed)
        if finding is not None:
            findings.append(finding)

    known_handles = load_upi_handles()
    details: dict[str, Any] = {
        "pa": parsed.pa,
        "pn": parsed.pn,
        "am": parsed.am_raw,
        "amount": parsed.amount,
        "cu": parsed.cu or "INR",
        "tn": parsed.tn,
        "mc": parsed.mc,
        "tr": parsed.tr,
        "url": parsed.url,
        "psp": known_handles.get(parsed.vpa_handle),
        "embedded_urls": [],
    }

    # UPI-06: Run URL analyzer on any embedded links and merge findings.
    seen_rule_ids = {f.rule_id for f in findings}
    for link in _extract_embedded_urls(parsed):
        details["embedded_urls"].append(link)
        url_result = analyze_url(link)
        for url_finding in url_result.findings:
            if url_finding.rule_id not in seen_rule_ids:
                findings.append(url_finding)
                seen_rule_ids.add(url_finding.rule_id)

    return score_findings(
        target_type="upi",
        target=parsed.raw_uri,
        findings=findings,
        details=details,
    )
