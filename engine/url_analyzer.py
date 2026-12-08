"""Static URL analyzer for UPIShield."""

from dataclasses import dataclass
from datetime import date, datetime, timezone
from functools import lru_cache
import ipaddress
import json
from pathlib import Path
import re
import socket
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

import httpx
from rapidfuzz.distance import Levenshtein
import tldextract
import whois

from engine.models import AnalysisResult, Finding
from engine.scoring import score_findings

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
KEYWORDS_FILE = DATA_DIR / "keywords.json"
BRANDS_FILE = DATA_DIR / "brands.json"

NETWORK_TIMEOUT_SECONDS = 5.0
MAX_REDIRECTS = 5
EXCESSIVE_REDIRECT_THRESHOLD = 3
NEW_DOMAIN_AGE_DAYS = 30
MAX_LOOKALIKE_DISTANCE = 2
_REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
_ALLOWED_SCHEMES = {"http", "https"}
_EXPLICIT_UNSAFE_SCHEMES = ("file:", "ftp:", "gopher:", "data:", "javascript:", "vbscript:")
_BANK_IN_HOST_PATTERN = re.compile(r"(?<![a-z0-9])bank[.-]in(?![a-z0-9])")
_BANK_IN_DOT_PATTERN = re.compile(r"(?<![a-z0-9])bank\.in(?![a-z0-9])")

# Use the bundled Public Suffix List snapshot without making network requests.
_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    extra_suffixes=["bank.in"],
)
_PRIVATE_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    extra_suffixes=["bank.in"],
    include_psl_private_domains=True,
)


@dataclass(frozen=True)
class ParsedUrl:
    """Normalized URL components used by URL analysis rules."""

    raw_url: str
    normalized_url: str
    scheme: str
    hostname: str
    registered_domain: str
    subdomain: str
    suffix: str
    path: str
    query: str
    is_ip: bool


@lru_cache(maxsize=1)
def load_keywords_config() -> dict[str, list[str]]:
    """Load scam keywords, suspicious TLDs, and URL shorteners from JSON."""
    with KEYWORDS_FILE.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return {
        "scam_keywords": [kw.lower() for kw in data.get("scam_keywords", [])],
        "suspicious_tlds": [tld.lower() for tld in data.get("suspicious_tlds", [])],
        "shorteners": [domain.lower() for domain in data.get("shorteners", [])],
        "trusted_platforms": [
            domain.lower() for domain in data.get("trusted_platforms", [])
        ],
    }


@lru_cache(maxsize=1)
def load_brands_config() -> dict[str, dict[str, Any]]:
    """Load official brand domains and keywords from JSON."""
    with BRANDS_FILE.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    # TODO: Populate verified sister domains in brands.json "related_domains" (e.g., icicidirect.com, kotakbank.com).
    return {
        brand: {
            "domains": [d.lower() for d in info.get("domains", [])],
            "related_domains": [d.lower() for d in info.get("related_domains", [])],
            "keywords": [k.lower() for k in info.get("keywords", [])],
        }
        for brand, info in data.items()
    }


def _is_exempt_domain(parsed: ParsedUrl) -> bool:
    """Return True if registered_domain is an official, related, or trusted domain."""
    if not parsed.registered_domain:
        return False
    trusted_platforms = set(load_keywords_config()["trusted_platforms"])
    if parsed.registered_domain in trusted_platforms:
        return True
    brands = load_brands_config()
    official_domains = {
        domain
        for info in brands.values()
        for domain in (*info["domains"], *info.get("related_domains", []))
    }
    return parsed.registered_domain in official_domains


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is a valid IPv4 or IPv6 address."""
    if not hostname:
        return False
    candidate = hostname.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _is_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only if an IP (including IPv4-mapped IPv6) is globally routable."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if not ip_obj.is_global:
        return False
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    return True


def _validate_url_target(url: str) -> tuple[str | None, str | None]:
    """Validate URL scheme and resolved IPs against SSRF.

    Returns (error_reason, failure_kind) where failure_kind is 'ssrf', 'dns', or None.
    """
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        return f"Blocked unsupported URL scheme: {scheme or 'unknown'}.", "ssrf"

    hostname = (parsed.hostname or "").strip("[]").lower()
    if not hostname:
        return "Blocked URL with missing hostname.", "ssrf"

    # Check literal IP directly if applicable, and always resolve via getaddrinfo.
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None and not _is_public_ip(literal_ip):
        return f"Blocked non-public IP address: {hostname}.", "ssrf"

    # Known limitation: DNS rebinding can occur between socket.getaddrinfo() check and httpx connect.
    try:
        addr_info = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        return f"DNS resolution failed for {hostname}: {exc}", "dns"

    if not addr_info:
        return f"DNS resolution returned no addresses for {hostname}.", "dns"

    for entry in addr_info:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            return f"Blocked invalid resolved IP address: {raw_ip}.", "ssrf"
        if not _is_public_ip(resolved_ip):
            return f"Blocked non-public resolved IP address: {raw_ip}.", "ssrf"

    return None, None


def parse_url(url: str) -> ParsedUrl:
    """Normalize and parse a URL string into structured components."""
    raw_url = url.strip()
    if not raw_url:
        raise ValueError("URL cannot be empty.")

    lowered = raw_url.lower()
    if "://" not in raw_url and lowered.startswith(_EXPLICIT_UNSAFE_SCHEMES):
        scheme_name = lowered.split(":", 1)[0]
        raise ValueError(
            f"Unsupported URL scheme '{scheme_name}'. Only http and https are allowed."
        )

    normalized_url = raw_url if "://" in raw_url else f"http://{raw_url}"
    parsed = urlparse(normalized_url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(
            f"Unsupported URL scheme '{scheme}'. Only http and https are allowed."
        )

    hostname = (parsed.hostname or "").lower()
    is_ip = _is_ip_address(hostname)

    if is_ip or not hostname:
        registered_domain = ""
        subdomain = ""
        suffix = ""
    else:
        ext = _TLD_EXTRACTOR(hostname)
        registered_domain = ext.top_domain_under_public_suffix.lower()
        subdomain = ext.subdomain.lower()
        suffix = ext.suffix.lower()

    return ParsedUrl(
        raw_url=raw_url,
        normalized_url=normalized_url,
        scheme=parsed.scheme.lower(),
        hostname=hostname,
        registered_domain=registered_domain,
        subdomain=subdomain,
        suffix=suffix,
        path=parsed.path or "",
        query=parsed.query or "",
        is_ip=is_ip,
    )


def check_lookalike_domain(parsed: ParsedUrl) -> Finding | None:
    """URL-01: Detect registered domains within edit distance <= 2 of a brand domain."""
    if parsed.is_ip or not parsed.registered_domain:
        return None

    brands = load_brands_config()
    all_official_domains = {
        domain for info in brands.values() for domain in info["domains"]
    }
    if parsed.registered_domain in all_official_domains:
        return None

    for brand_name, info in brands.items():
        for official_domain in info["domains"]:
            distance = Levenshtein.distance(parsed.registered_domain, official_domain)
            if 0 < distance <= MAX_LOOKALIKE_DISTANCE:
                return Finding(
                    rule_id="URL-01",
                    title=f"Lookalike domain impersonating {brand_name}",
                    severity="high",
                    points=35,
                    explanation=(
                        f"This website address ({parsed.registered_domain}) looks "
                        f"almost identical to the official {brand_name} site "
                        f"({official_domain}), which is a common phishing trick."
                    ),
                )
    return None


def _keyword_matches_tokens(keyword: str, tokens: set[str]) -> bool:
    """Return True if keyword matches any token exactly or as a >=5-char substring."""
    return keyword in tokens or (
        len(keyword) >= 5 and any(keyword in token for token in tokens)
    )


def check_brand_in_subdomain_or_path(parsed: ParsedUrl) -> Finding | None:
    """URL-02: Detect brand names in host or path on non-official domains."""
    if parsed.is_ip or not parsed.registered_domain:
        return None
    if parsed.suffix == "bank.in" and parsed.hostname.endswith(".bank.in"):
        return None

    brands = load_brands_config()
    all_official_domains = {
        domain
        for info in brands.values()
        for domain in (*info["domains"], *info.get("related_domains", []))
    }
    if parsed.registered_domain in all_official_domains:
        return None

    host_tokens = set(re.findall(r"[a-z0-9]+", parsed.hostname.lower()))
    path_tokens = set(re.findall(r"[a-z0-9]+", parsed.path.lower()))
    if not host_tokens and not path_tokens:
        return None

    trusted_platforms = set(load_keywords_config()["trusted_platforms"])
    is_trusted_platform = parsed.registered_domain in trusted_platforms

    for brand_name, info in brands.items():
        for keyword in info["keywords"]:
            if _keyword_matches_tokens(keyword, host_tokens):
                return Finding(
                    rule_id="URL-02",
                    title=f"{brand_name} name used on an unofficial website",
                    severity="high",
                    points=25,
                    explanation=(
                        f"This link mentions {brand_name}, but the actual website "
                        f"({parsed.registered_domain}) is not an official {brand_name} domain."
                    ),
                )
            if not is_trusted_platform and _keyword_matches_tokens(keyword, path_tokens):
                return Finding(
                    rule_id="URL-02",
                    title=f"{brand_name} name in URL path on an unofficial website",
                    severity="medium",
                    points=10,
                    explanation=(
                        f"This link mentions {brand_name} in its path, but the website "
                        f"({parsed.registered_domain}) is not an official {brand_name} domain."
                    ),
                )
    return None


def check_punycode(parsed: ParsedUrl) -> Finding | None:
    """URL-03: Detect punycode (xn--) or non-ASCII homograph domains."""
    if not parsed.hostname:
        return None

    labels = parsed.hostname.split(".")
    has_punycode = any(label.startswith("xn--") for label in labels)
    has_non_ascii = not parsed.hostname.isascii()

    if has_punycode or has_non_ascii:
        return Finding(
            rule_id="URL-03",
            title="Lookalike hidden characters in web address",
            severity="high",
            points=30,
            explanation=(
                "This web address uses special hidden characters (punycode) "
                "that can make a fake site look like a trusted brand."
            ),
        )
    return None


def check_shortener(parsed: ParsedUrl) -> Finding | None:
    """URL-04: Detect known URL shortener domains."""
    shorteners = set(load_keywords_config()["shorteners"])
    if parsed.registered_domain in shorteners or parsed.hostname in shorteners:
        return Finding(
            rule_id="URL-04",
            title="Shortened link hides the real destination",
            severity="medium",
            points=10,
            explanation=(
                "This link uses a URL shortener, which hides the actual "
                "website you will land on."
            ),
        )
    return None


def check_raw_ip(parsed: ParsedUrl) -> Finding | None:
    """URL-05: Detect a raw IP address used instead of a domain name."""
    if parsed.is_ip:
        return Finding(
            rule_id="URL-05",
            title="Raw IP address instead of a website name",
            severity="high",
            points=30,
            explanation=(
                "This link uses a raw numeric IP address instead of a normal "
                "website name, which is a common sign of a scam site."
            ),
        )
    return None


def check_suspicious_tld(parsed: ParsedUrl) -> Finding | None:
    """URL-06: Detect top-level domains frequently abused in phishing."""
    if parsed.is_ip or not parsed.suffix:
        return None

    suspicious_tlds = set(load_keywords_config()["suspicious_tlds"])
    full_tld = f".{parsed.suffix}"
    top_tld = f".{parsed.suffix.split('.')[-1]}"

    if full_tld in suspicious_tlds or top_tld in suspicious_tlds:
        return Finding(
            rule_id="URL-06",
            title="Unusual or high-risk domain ending",
            severity="low",
            points=10,
            explanation=(
                f"This link ends with '{full_tld}', a domain ending commonly "
                "used by temporary or scam websites."
            ),
        )
    return None


def check_scam_keywords(parsed: ParsedUrl) -> Finding | None:
    """URL-07: Detect common phishing and urgency keywords in the URL."""
    if _is_exempt_domain(parsed):
        return None

    keywords = load_keywords_config()["scam_keywords"]
    host_tokens = set(re.findall(r"[a-z]+|[0-9]+", parsed.hostname.lower()))
    path_query = f"{parsed.path}?{parsed.query}".lower()
    path_tokens = set(re.findall(r"[a-z0-9]+", path_query))
    tokens = host_tokens | path_tokens
    searchable = f"{parsed.hostname}{path_query}".lower()

    matched: list[str] = []
    for keyword in keywords:
        if "-" in keyword:
            if keyword in searchable:
                matched.append(keyword)
        elif keyword in tokens:
            matched.append(keyword)

    if matched:
        preview = ", ".join(matched[:4])
        return Finding(
            rule_id="URL-07",
            title="Scam-related words in the link",
            severity="medium",
            points=10,
            explanation=(
                f"This link contains words often used in scams ({preview}) "
                "to pressure you into acting quickly."
            ),
        )
    return None


def check_no_https(parsed: ParsedUrl) -> Finding | None:
    """URL-08: Detect links that do not use HTTPS encryption."""
    if parsed.scheme != "https":
        return Finding(
            rule_id="URL-08",
            title="Website does not use secure HTTPS",
            severity="low",
            points=10,
            explanation=(
                "This link does not use HTTPS encryption, so any information "
                "you enter could be seen or altered."
            ),
        )
    return None


def _normalize_creation_date(raw_date: Any) -> datetime | None:
    """Extract the earliest datetime from a python-whois creation_date value."""
    candidates = raw_date if isinstance(raw_date, list) else [raw_date]
    parsed_dates: list[datetime] = []

    for item in candidates:
        if isinstance(item, datetime):
            dt = item if item.tzinfo is not None else item.replace(tzinfo=timezone.utc)
            parsed_dates.append(dt)
        elif isinstance(item, date):
            parsed_dates.append(
                datetime(item.year, item.month, item.day, tzinfo=timezone.utc)
            )

    return min(parsed_dates) if parsed_dates else None


def check_domain_age(parsed: ParsedUrl) -> Finding | None:
    """URL-09: Flag domains registered less than 30 days ago via WHOIS."""
    if parsed.is_ip or not parsed.registered_domain:
        return None

    try:
        record = whois.whois(parsed.registered_domain)
        created_at = _normalize_creation_date(
            getattr(record, "creation_date", None) if record else None
        )
    except Exception:
        created_at = None

    if created_at is None:
        return Finding(
            rule_id="URL-09",
            title="Domain age could not be verified",
            severity="low",
            points=0,
            explanation=(
                "We could not verify when this website domain was registered."
            ),
        )

    age_days = (datetime.now(timezone.utc) - created_at).days
    if age_days < NEW_DOMAIN_AGE_DAYS:
        return Finding(
            rule_id="URL-09",
            title="Very newly registered website",
            severity="high",
            points=25,
            explanation=(
                f"This website domain was registered only {max(0, age_days)} days ago. "
                "Scam websites are often created very recently."
            ),
        )
    return None


def check_excessive_redirects(redirect_count: int) -> Finding | None:
    """URL-10: Flag links that redirect more than 3 times."""
    if redirect_count > EXCESSIVE_REDIRECT_THRESHOLD:
        return Finding(
            rule_id="URL-10",
            title="Link redirects too many times",
            severity="medium",
            points=10,
            explanation=(
                f"This link bounces through {redirect_count} redirects before "
                "reaching a destination, which is often used to hide scam pages."
            ),
        )
    return None


def check_apk_download(parsed: ParsedUrl) -> Finding | None:
    """URL-11: Detect links pointing directly to an Android APK download."""
    if parsed.path.lower().endswith(".apk"):
        return Finding(
            rule_id="URL-11",
            title="Link downloads an Android app (.apk) file",
            severity="high",
            points=25,
            explanation=(
                "This link points directly to an Android app (.apk) file. "
                "Installing apps outside the Google Play Store is a common way "
                "banking scams steal your data."
            ),
        )
    return None


def check_bank_in_domain(parsed: ParsedUrl) -> Finding | None:
    """BANK-IN: Informational finding for RBI-regulated .bank.in domains."""
    if parsed.is_ip:
        return None
    if parsed.suffix == "bank.in" and parsed.hostname.endswith(".bank.in"):
        return Finding(
            rule_id="BANK-IN",
            title="RBI-regulated .bank.in domain",
            severity="low",
            points=0,
            explanation=(
                "This website uses the .bank.in domain, which is reserved for "
                "banks regulated by the RBI."
            ),
        )
    return None


def check_bank_in_spoofing(parsed: ParsedUrl) -> Finding | None:
    """URL-12: Detect 'bank.in' or 'bank-in' spoofing on non-.bank.in domains."""
    hostname = parsed.hostname.lower()
    if hostname.endswith(".bank.in") or hostname == "bank.in":
        return None
    if _BANK_IN_HOST_PATTERN.search(hostname) or _BANK_IN_DOT_PATTERN.search(
        parsed.path.lower()
    ):
        return Finding(
            rule_id="URL-12",
            title="Fake .bank.in banking domain",
            severity="high",
            points=30,
            explanation=(
                "This link uses 'bank.in' or 'bank-in' to impersonate an "
                "official RBI-regulated bank website, but it is hosted on a "
                "different domain."
            ),
        )
    return None


def check_user_hosting_platform(parsed: ParsedUrl) -> Finding | None:
    """URL-13: Detect pages hosted under a private PSL user-hosting suffix."""
    if parsed.is_ip or not parsed.hostname or _is_exempt_domain(parsed):
        return None
    ext = _PRIVATE_TLD_EXTRACTOR(parsed.hostname)
    if ext.is_private and ext.domain:
        return Finding(
            rule_id="URL-13",
            title="Hosted on a free or user-hosting platform",
            severity="medium",
            points=15,
            explanation=(
                "This page is hosted on a free website or hosting platform "
                "where anyone can create pages."
            ),
        )
    return None


def check_random_looking_label(parsed: ParsedUrl) -> Finding | None:
    """URL-14: Detect random-looking numeric or alphanumeric hostname labels."""
    if parsed.is_ip or not parsed.hostname or _is_exempt_domain(parsed):
        return None

    host_labels = parsed.hostname.lower().split(".")
    if parsed.suffix:
        suffix_parts = len(parsed.suffix.split("."))
        candidate_labels = host_labels[:-suffix_parts]
    else:
        candidate_labels = host_labels

    for label in candidate_labels:
        if not label or label == "www":
            continue
        is_all_digits = label.isdigit() and len(label) >= 5
        digit_count = sum(1 for ch in label if ch.isdigit())
        letter_count = sum(1 for ch in label if ch.isalpha())
        is_mixed_random = (
            len(label) >= 8
            and letter_count > 0
            and digit_count > 0
            and (digit_count / len(label)) >= 0.3
        )
        if is_all_digits or is_mixed_random:
            return Finding(
                rule_id="URL-14",
                title="Random-looking web address label",
                severity="low",
                points=10,
                explanation=(
                    "This web address contains an unusual numeric or "
                    "machine-generated label, which is common in temporary scam links."
                ),
            )
    return None


URL_RULES: list[Callable[[ParsedUrl], Finding | None]] = [
    check_lookalike_domain,
    check_brand_in_subdomain_or_path,
    check_punycode,
    check_shortener,
    check_raw_ip,
    check_suspicious_tld,
    check_scam_keywords,
    check_no_https,
    check_domain_age,
    check_apk_download,
    check_bank_in_domain,
    check_bank_in_spoofing,
    check_user_hosting_platform,
    check_random_looking_label,
]


def resolve_url_redirects(
    url: str,
) -> tuple[str | None, list[str], str | None, str | None]:
    """Follow up to 5 redirects manually without downloading response bodies.

    Returns (final_url, redirect_chain, error_message, failure_kind).
    """
    current_url = url
    chain: list[str] = [current_url]

    try:
        with httpx.Client(
            timeout=NETWORK_TIMEOUT_SECONDS,
            follow_redirects=False,
        ) as client:
            for _ in range(MAX_REDIRECTS):
                reason, failure_kind = _validate_url_target(current_url)
                if reason is not None:
                    return None, chain, reason, failure_kind

                with client.stream("GET", current_url) as response:
                    if response.status_code not in _REDIRECT_STATUS_CODES:
                        return current_url, chain, None, None
                    location = response.headers.get("location")
                    if not location:
                        return current_url, chain, None, None
                    next_url = urljoin(current_url, location)
                    chain.append(next_url)
                    current_url = next_url

            reason, failure_kind = _validate_url_target(current_url)
            if reason is not None:
                return None, chain, reason, failure_kind
        return current_url, chain, None, None
    except (httpx.HTTPError, UnicodeError, ValueError) as exc:
        return None, chain, str(exc), None


def _run_rules(parsed: ParsedUrl) -> list[Finding]:
    """Run all URL rules against a parsed URL and return matched findings."""
    findings: list[Finding] = []
    for rule in URL_RULES:
        finding = rule(parsed)
        if finding is not None:
            findings.append(finding)
    return findings


def analyze_url(url: str) -> AnalysisResult:
    """Analyze a URL using static and network-safe checks and return AnalysisResult."""
    parsed = parse_url(url)
    findings = _run_rules(parsed)

    details: dict[str, Any] = {
        "normalized_url": parsed.normalized_url,
        "scheme": parsed.scheme,
        "hostname": parsed.hostname,
        "registered_domain": parsed.registered_domain,
        "subdomain": parsed.subdomain,
        "suffix": parsed.suffix,
        "is_ip": parsed.is_ip,
    }

    final_url, redirect_chain, resolve_error, failure_kind = resolve_url_redirects(
        parsed.normalized_url
    )
    redirect_count = max(0, len(redirect_chain) - 1)
    details["redirect_chain"] = redirect_chain
    details["redirect_count"] = redirect_count
    details["resolved_url"] = final_url
    if resolve_error:
        details["resolve_error"] = resolve_error
    if failure_kind == "ssrf":
        details["ssrf_blocked"] = True
        findings.append(
            Finding(
                rule_id="URL-SAFE",
                title="Live checks skipped for safety",
                severity="low",
                points=0,
                explanation=(
                    "Live redirect checks were skipped for safety because the link "
                    "targets a local, private, or restricted address."
                ),
            )
        )
    elif failure_kind == "dns":
        details["dns_failed"] = True
        findings.append(
            Finding(
                rule_id="URL-NET",
                title="Website could not be reached",
                severity="low",
                points=0,
                explanation=(
                    "We could not reach this website. It may not exist or may "
                    "have been taken down."
                ),
            )
        )

    redirect_finding = check_excessive_redirects(redirect_count)
    if redirect_finding is not None:
        findings.append(redirect_finding)

    if final_url and final_url != parsed.normalized_url:
        final_parsed = parse_url(final_url)
        details["final_hostname"] = final_parsed.hostname
        details["final_registered_domain"] = final_parsed.registered_domain

        seen_rule_ids = {finding.rule_id for finding in findings}
        for extra_finding in _run_rules(final_parsed):
            if extra_finding.rule_id not in seen_rule_ids:
                findings.append(extra_finding)
                seen_rule_ids.add(extra_finding.rule_id)

    return score_findings(
        target_type="url",
        target=parsed.raw_url,
        findings=findings,
        details=details,
    )
