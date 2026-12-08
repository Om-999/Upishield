"""Unit tests for engine.url_analyzer (URL-01 through URL-11)."""

from datetime import datetime, timedelta, timezone
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx
import pytest

from engine.url_analyzer import (
    analyze_url,
    check_apk_download,
    check_brand_in_subdomain_or_path,
    check_domain_age,
    check_excessive_redirects,
    check_lookalike_domain,
    check_no_https,
    check_punycode,
    check_raw_ip,
    check_scam_keywords,
    check_shortener,
    check_suspicious_tld,
    parse_url,
)


def _mock_stream_response(status_code: int, location: str | None = None) -> MagicMock:
    response = MagicMock()
    response.status_code = status_code
    response.headers = {"location": location} if location else {}
    cm = MagicMock()
    cm.__enter__.return_value = response
    cm.__exit__.return_value = False
    return cm


@pytest.fixture(autouse=True)
def _mock_network_and_whois():
    """Prevent any real network or WHOIS calls during unit tests."""
    default_resp = _mock_stream_response(200)
    mock_client = MagicMock()
    mock_client.stream.return_value = default_resp
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    old_domain = SimpleNamespace(
        creation_date=datetime.now(timezone.utc) - timedelta(days=3650)
    )

    with (
        patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm),
        patch("engine.url_analyzer.whois.whois", return_value=old_domain),
        patch(
            "engine.url_analyzer.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        ),
    ):
        yield


# --- URL-01: Lookalike domain ---


def test_url01_lookalike_domain_positive() -> None:
    finding = check_lookalike_domain(parse_url("https://ph0nepe.com/login"))
    assert finding is not None
    assert finding.rule_id == "URL-01"
    assert finding.points == 35


def test_url01_official_domain_negative() -> None:
    assert check_lookalike_domain(parse_url("https://www.phonepe.com/about")) is None


def test_url01_unrelated_domain_negative() -> None:
    assert check_lookalike_domain(parse_url("https://example.org/home")) is None


# --- URL-02: Brand name in subdomain/path ---


def test_url02_brand_in_subdomain_positive() -> None:
    finding = check_brand_in_subdomain_or_path(
        parse_url("https://phonepe-kyc.evil.org/login")
    )
    assert finding is not None
    assert finding.rule_id == "URL-02"
    assert finding.points == 25


def test_url02_brand_in_path_positive() -> None:
    finding = check_brand_in_subdomain_or_path(
        parse_url("https://evil.org/hdfc/verify")
    )
    assert finding is not None
    assert finding.rule_id == "URL-02"
    assert finding.points == 10


def test_url02_trusted_platform_path_negative() -> None:
    url = "https://github.com/phonepe/phonepe-sdk/verify"
    assert check_brand_in_subdomain_or_path(parse_url(url)) is None
    result = analyze_url(url)
    assert result.score < 30
    assert result.level == "Low risk"


@pytest.mark.parametrize(
    "phishing_url",
    [
        "https://sbi.co.in.secure-login.xyz",
        "https://phonepe-refund.top",
    ],
)
def test_url02_real_phishing_patterns_positive(phishing_url: str) -> None:
    finding = check_brand_in_subdomain_or_path(parse_url(phishing_url))
    assert finding is not None
    assert finding.rule_id == "URL-02"
    assert finding.points == 25
    result = analyze_url(phishing_url)
    assert result.score >= 30


def test_url02_official_domain_negative() -> None:
    assert (
        check_brand_in_subdomain_or_path(
            parse_url("https://business.phonepe.com/phonepe-switch")
        )
        is None
    )


# --- URL-03: Punycode / IDN homograph ---


def test_url03_punycode_positive() -> None:
    finding = check_punycode(parse_url("https://xn--pple-43d.com/login"))
    assert finding is not None
    assert finding.rule_id == "URL-03"
    assert finding.points == 30


def test_url03_non_ascii_homograph_positive() -> None:
    finding = check_punycode(parse_url("https://аpple.com"))
    assert finding is not None
    assert finding.rule_id == "URL-03"


def test_url03_punycode_negative() -> None:
    assert check_punycode(parse_url("https://www.phonepe.com/about")) is None


# --- URL-04: URL shortener + mocked resolution ---


def test_url04_shortener_positive() -> None:
    finding = check_shortener(parse_url("https://bit.ly/3xyzABC"))
    assert finding is not None
    assert finding.rule_id == "URL-04"
    assert finding.points == 10


def test_url04_shortener_negative() -> None:
    assert check_shortener(parse_url("https://sbi.co.in/web/personal-banking")) is None


def test_url04_resolves_and_analyzes_final_url() -> None:
    redirect_resp = _mock_stream_response(301, "http://45.133.1.50/kyc-update")
    final_resp = _mock_stream_response(200)

    mock_client = MagicMock()
    mock_client.stream.side_effect = [redirect_resp, final_resp]
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    with patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm):
        result = analyze_url("https://bit.ly/free-kyc")

    rule_ids = {f.rule_id for f in result.findings}
    assert "URL-04" in rule_ids
    assert "URL-05" in rule_ids
    assert "URL-07" in rule_ids
    assert "URL-08" in rule_ids
    assert result.details["resolved_url"] == "http://45.133.1.50/kyc-update"
    assert result.score == 60
    assert result.level == "High risk"


def test_url04_handles_network_error_gracefully() -> None:
    mock_client = MagicMock()
    mock_client.stream.side_effect = httpx.ConnectError("Connection failed")
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    with patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm):
        result = analyze_url("https://tinyurl.com/abc123")

    assert [f.rule_id for f in result.findings] == ["URL-04"]
    assert result.details["resolved_url"] is None
    assert "resolve_error" in result.details


def test_resolve_handles_invalid_idna_gracefully() -> None:
    mock_client = MagicMock()
    mock_client.stream.side_effect = UnicodeError("Invalid IDNA codepoint")
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    with patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm):
        result = analyze_url("http://xn--sbi-90a.xyz/refund")

    assert result.details["resolved_url"] is None
    assert "resolve_error" in result.details
    assert result.score >= 60


# --- URL-05: Raw IP address ---


def test_url05_raw_ipv4_positive() -> None:
    finding = check_raw_ip(parse_url("http://103.21.244.0/upi"))
    assert finding is not None
    assert finding.rule_id == "URL-05"
    assert finding.points == 30


def test_url05_raw_ipv6_positive() -> None:
    finding = check_raw_ip(parse_url("http://[2001:db8::1]/login"))
    assert finding is not None
    assert finding.rule_id == "URL-05"


def test_url05_raw_ip_negative() -> None:
    assert check_raw_ip(parse_url("https://paytm.com")) is None


# --- URL-06: Suspicious TLD ---


def test_url06_suspicious_tld_positive() -> None:
    finding = check_suspicious_tld(parse_url("https://sbi-help.xyz/login"))
    assert finding is not None
    assert finding.rule_id == "URL-06"
    assert finding.points == 10


def test_url06_suspicious_tld_negative() -> None:
    assert check_suspicious_tld(parse_url("https://hdfcbank.com")) is None
    assert check_suspicious_tld(parse_url("http://127.0.0.1/test")) is None


# --- URL-07: Scam keywords ---


def test_url07_scam_keywords_positive() -> None:
    finding = check_scam_keywords(parse_url("https://example.com/kyc-update/verify"))
    assert finding is not None
    assert finding.rule_id == "URL-07"
    assert finding.points == 10


def test_url07_scam_keywords_negative() -> None:
    assert check_scam_keywords(parse_url("https://npci.org.in/what-we-do/upi")) is None


# --- URL-08: No HTTPS ---


def test_url08_no_https_positive() -> None:
    finding = check_no_https(parse_url("http://example.com"))
    assert finding is not None
    assert finding.rule_id == "URL-08"
    assert finding.points == 10


def test_url08_missing_scheme_positive() -> None:
    finding = check_no_https(parse_url("example.com/pay"))
    assert finding is not None
    assert finding.rule_id == "URL-08"


def test_url08_https_negative() -> None:
    assert check_no_https(parse_url("https://example.com")) is None


# --- URL-09: Domain age (WHOIS) ---


def test_url09_new_domain_positive() -> None:
    recent = SimpleNamespace(
        creation_date=datetime.now(timezone.utc) - timedelta(days=5)
    )
    with patch("engine.url_analyzer.whois.whois", return_value=recent):
        finding = check_domain_age(parse_url("https://brandnew-site.com"))

    assert finding is not None
    assert finding.rule_id == "URL-09"
    assert finding.points == 25


def test_url09_whois_failure_zero_points_note() -> None:
    with patch("engine.url_analyzer.whois.whois", side_effect=RuntimeError("WHOIS timeout")):
        finding = check_domain_age(parse_url("https://unknown-whois.com"))

    assert finding is not None
    assert finding.rule_id == "URL-09"
    assert finding.points == 0
    assert "could not verify" in finding.explanation.lower()


def test_url09_established_domain_negative() -> None:
    assert check_domain_age(parse_url("https://sbi.co.in")) is None


# --- URL-10: Excessive redirects ---


def test_url10_excessive_redirects_positive() -> None:
    finding = check_excessive_redirects(4)
    assert finding is not None
    assert finding.rule_id == "URL-10"
    assert finding.points == 10


def test_url10_excessive_redirects_negative() -> None:
    assert check_excessive_redirects(3) is None


def test_url10_analyze_url_flags_four_redirects() -> None:
    mock_client = MagicMock()
    mock_client.stream.side_effect = [
        _mock_stream_response(302, "https://hop1.example.org/a"),
        _mock_stream_response(302, "https://hop2.example.org/b"),
        _mock_stream_response(302, "https://hop3.example.org/c"),
        _mock_stream_response(302, "https://hop4.example.org/d"),
        _mock_stream_response(200),
    ]
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    with patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm):
        result = analyze_url("https://start.example.org")

    assert result.details["redirect_count"] == 4
    assert any(f.rule_id == "URL-10" for f in result.findings)


# --- URL-11: APK download link ---


def test_url11_apk_download_positive() -> None:
    finding = check_apk_download(parse_url("https://example.org/files/yono-update.apk"))
    assert finding is not None
    assert finding.rule_id == "URL-11"
    assert finding.points == 25


def test_url11_apk_download_negative() -> None:
    assert check_apk_download(parse_url("https://example.org/help.html")) is None


# --- End-to-end analyze_url ---


def test_analyze_url_benign() -> None:
    result = analyze_url("https://www.npci.org.in/what-we-do/upi/product-overview")
    assert result.target_type == "url"
    assert result.score == 0
    assert result.level == "Low risk"
    assert result.findings == []


def test_analyze_url_high_risk() -> None:
    result = analyze_url("http://xn--sbi-90a.xyz/kyc/refund")
    assert result.score == 85
    assert result.level == "High risk"
    assert {f.rule_id for f in result.findings} == {
        "URL-02",
        "URL-03",
        "URL-06",
        "URL-07",
        "URL-08",
    }


def test_analyze_url_empty_raises() -> None:
    with pytest.raises(ValueError):
        analyze_url("   ")


# --- SSRF protection & scheme allowlist ---


@pytest.mark.parametrize(
    ("target_url", "resolved_ip"),
    [
        ("http://localhost/admin", "127.0.0.1"),
        ("http://127.0.0.1/admin", "127.0.0.1"),
        ("http://10.0.0.1/internal", "10.0.0.1"),
        ("http://172.16.0.1/internal", "172.16.0.1"),
        ("http://192.168.1.1/router", "192.168.1.1"),
        ("http://169.254.169.254/latest/meta-data", "169.254.169.254"),
        ("http://[::1]/admin", "::1"),
        ("http://[::ffff:127.0.0.1]/admin", "::ffff:127.0.0.1"),
        ("http://100.64.0.1/cgnat", "100.64.0.1"),
    ],
)
def test_ssrf_blocks_non_public_targets_without_sending_request(
    target_url: str,
    resolved_ip: str,
) -> None:
    mock_client = MagicMock()
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    family = socket.AF_INET6 if ":" in resolved_ip else socket.AF_INET
    addr_entry = (family, socket.SOCK_STREAM, 6, "", (resolved_ip, 0))

    with (
        patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm),
        patch("engine.url_analyzer.socket.getaddrinfo", return_value=[addr_entry]),
    ):
        result = analyze_url(target_url)

    mock_client.stream.assert_not_called()
    assert result.details.get("ssrf_blocked") is True
    assert result.details["resolved_url"] is None
    safe_findings = [f for f in result.findings if f.rule_id == "URL-SAFE"]
    assert len(safe_findings) == 1
    assert safe_findings[0].points == 0
    # Static rules (e.g., URL-08 no HTTPS) still run.
    assert any(f.rule_id == "URL-08" for f in result.findings)


def test_ssrf_allows_public_ip_with_mocked_dns() -> None:
    mock_client = MagicMock()
    mock_client.stream.return_value = _mock_stream_response(200)
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    addr_entry = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
    with (
        patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm),
        patch("engine.url_analyzer.socket.getaddrinfo", return_value=[addr_entry]),
    ):
        result = analyze_url("https://93.184.216.34/login")

    mock_client.stream.assert_called_once()
    assert result.details.get("ssrf_blocked") is None
    assert result.details["resolved_url"] == "https://93.184.216.34/login"


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/archive.zip",
        "gopher://127.0.0.1:6379/_INFO",
        "data:text/html,<script>alert(1)</script>",
    ],
)
def test_non_http_schemes_rejected(bad_url: str) -> None:
    with pytest.raises(ValueError):
        analyze_url(bad_url)


def test_ssrf_blocks_redirect_from_public_url_to_private_ip() -> None:
    redirect_resp = _mock_stream_response(302, "http://192.168.1.1/admin")
    mock_client = MagicMock()
    mock_client.stream.return_value = redirect_resp
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    def _fake_getaddrinfo(host: str, *_args, **_kwargs):
        if host == "192.168.1.1":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.1", 0))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    with (
        patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm),
        patch("engine.url_analyzer.socket.getaddrinfo", side_effect=_fake_getaddrinfo),
    ):
        result = analyze_url("https://bit.ly/public-to-private")

    # Hop 1 was fetched, hop 2 (private IP) was blocked before any request.
    assert mock_client.stream.call_count == 1
    assert result.details.get("ssrf_blocked") is True
    assert result.details["resolved_url"] is None
    assert any(f.rule_id == "URL-SAFE" and f.points == 0 for f in result.findings)


# --- .bank.in parsing, BANK-IN, URL-12, URL-NET, related_domains ---


def test_bank_in_domain_parsing() -> None:
    parsed = parse_url("https://www.hdfc.bank.in/")
    assert parsed.subdomain == "www"
    assert parsed.registered_domain == "hdfc.bank.in"
    assert parsed.suffix == "bank.in"


def test_bank_in_gets_info_finding_and_no_url02() -> None:
    result = analyze_url("https://www.hdfc.bank.in/")
    rule_ids = {f.rule_id for f in result.findings}
    assert "BANK-IN" in rule_ids
    assert "URL-02" not in rule_ids
    bank_finding = next(f for f in result.findings if f.rule_id == "BANK-IN")
    assert bank_finding.points == 0
    assert "reserved for banks regulated by the rbi" in bank_finding.explanation.lower()
    assert result.score == 0
    assert result.level == "Low risk"


def test_hdfcbank_redirect_to_bank_in_is_low_risk() -> None:
    redirect_resp = _mock_stream_response(301, "https://www.hdfc.bank.in/")
    final_resp = _mock_stream_response(200)

    mock_client = MagicMock()
    mock_client.stream.side_effect = [redirect_resp, final_resp]
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    with patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm):
        result = analyze_url("https://www.hdfcbank.com")

    assert result.details["resolved_url"] == "https://www.hdfc.bank.in/"
    assert result.level == "Low risk"
    assert "URL-02" not in {f.rule_id for f in result.findings}


@pytest.mark.parametrize(
    "spoofed_url",
    [
        "https://sbi.bank.in.secure-login.xyz",
        "https://sbi-bank-in.top",
        "https://secure-sbi-bank-in-login.com",
        "https://evil.com/redirect/sbi.bank.in/login",
    ],
)
def test_url12_bank_in_spoofing_positive(spoofed_url: str) -> None:
    result = analyze_url(spoofed_url)
    url12 = [f for f in result.findings if f.rule_id == "URL-12"]
    assert len(url12) == 1
    assert url12[0].points == 30
    assert result.score >= 30


@pytest.mark.parametrize(
    "benign_url",
    [
        "https://example.com/best-bank-in-india",
        "https://example.com/open-account-bank-in-mumbai",
        "https://example.com/bank-interest-rates",
        "https://www.examplebank.in/",
        "https://www.hdfc.bank.in/",
    ],
)
def test_url12_bank_in_spoofing_negative(benign_url: str) -> None:
    result = analyze_url(benign_url)
    assert not any(f.rule_id == "URL-12" for f in result.findings)


def test_dns_failure_gives_url_net_and_no_url_safe() -> None:
    mock_client = MagicMock()
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    with (
        patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm),
        patch(
            "engine.url_analyzer.socket.getaddrinfo",
            side_effect=socket.gaierror("Name or service not known"),
        ),
    ):
        result = analyze_url("https://nonexistent-domain.example")

    rule_ids = {f.rule_id for f in result.findings}
    assert "URL-NET" in rule_ids
    assert "URL-SAFE" not in rule_ids
    assert result.details.get("ssrf_blocked") is None
    net_finding = next(f for f in result.findings if f.rule_id == "URL-NET")
    assert net_finding.points == 0
    assert "private" not in net_finding.explanation.lower()


def test_related_domains_exempts_url02_and_flags_unrelated() -> None:
    mock_brands = {
        "ICICI Bank": {
            "domains": ["icicibank.com"],
            "related_domains": ["icicidirect.com"],
            "keywords": ["icici"],
        }
    }
    with patch("engine.url_analyzer.load_brands_config", return_value=mock_brands):
        assert (
            check_brand_in_subdomain_or_path(parse_url("https://www.icicidirect.com/refund"))
            is None
        )
        unrelated = check_brand_in_subdomain_or_path(
            parse_url("https://icici-help.example.org/login")
        )
        assert unrelated is not None
        assert unrelated.rule_id == "URL-02"


# --- URL-07 boundary tokenization, URL-13, URL-14, and benign thresholds ---


def test_url07_hostname_boundary_tokenization_and_exemptions() -> None:
    res = analyze_url("https://2022kyc.example-site.info")
    assert any(f.rule_id == "URL-07" for f in res.findings)
    assert res.score < 30

    res_login = analyze_url("https://login.example-site.info")
    assert any(f.rule_id == "URL-07" for f in res_login.findings)

    # Exempt official/trusted domains even with scam-like keywords
    res_google = analyze_url("https://accounts.google.com")
    assert not any(f.rule_id == "URL-07" for f in res_google.findings)


def test_url13_user_hosting_platform_positive_and_negative() -> None:
    res_web_app = analyze_url("https://kyc-demo123.web.app")
    u13 = [f for f in res_web_app.findings if f.rule_id == "URL-13"]
    assert len(u13) == 1
    assert u13[0].points == 15
    assert "free website or hosting platform" in u13[0].explanation.lower()

    res_gh_pages = analyze_url("https://user.github.io")
    assert any(f.rule_id == "URL-13" for f in res_gh_pages.findings)
    assert res_gh_pages.score < 30

    # Bare platform suffix without user label must not fire URL-13
    res_bare = analyze_url("https://github.io")
    assert not any(f.rule_id == "URL-13" for f in res_bare.findings)


def test_url14_random_looking_label_positive_and_negative() -> None:
    res_digits = analyze_url("https://12345.example-host.com")
    u14 = [f for f in res_digits.findings if f.rule_id == "URL-14"]
    assert len(u14) == 1
    assert u14[0].points == 10

    res_mixed = analyze_url("https://ab12cd34ef.example-host.com")
    assert any(f.rule_id == "URL-14" for f in res_mixed.findings)

    res_cf = analyze_url("https://d111111abcdef8.cloudfront.net")
    cf_rules = {f.rule_id for f in res_cf.findings}
    assert {"URL-13", "URL-14"} <= cf_rules
    assert res_cf.score < 30

    res_clean = analyze_url("https://www.example-host.com")
    assert not any(f.rule_id == "URL-14" for f in res_clean.findings)


@pytest.mark.parametrize(
    "benign_url",
    [
        "https://www.google.com",
        "https://accounts.google.com",
        "https://login.microsoftonline.com",
        "https://github.com",
        "https://docs.python.org",
        "https://www.hdfc.bank.in",
        "https://application.axis.bank.in",
        "https://user.github.io",
        "https://d111111abcdef8.cloudfront.net",
    ],
)
def test_well_known_and_hosting_benign_urls_below_30(benign_url: str) -> None:
    result = analyze_url(benign_url)
    assert result.score < 30
    assert result.level == "Low risk"


def test_exempt_domains_cannot_reach_30_from_new_rules() -> None:
    # Trusted platform (github.com) and official domain (hdfcbank.com)
    for url in (
        "https://12345.kyc-login.github.com/verify/refund",
        "https://99999.login.hdfcbank.com/kyc/otp",
    ):
        res = analyze_url(url)
        assert res.score < 30
        assert not ({f.rule_id for f in res.findings} & {"URL-07", "URL-13", "URL-14"})

    # Related domain from brands.json
    mock_brands = {
        "ICICI Bank": {
            "domains": ["icicibank.com"],
            "related_domains": ["icicidirect.com"],
            "keywords": ["icici"],
        }
    }
    with patch("engine.url_analyzer.load_brands_config", return_value=mock_brands):
        res_rel = analyze_url("https://12345.login.icicidirect.com/verify")
    assert res_rel.score < 30
    assert not ({f.rule_id for f in res_rel.findings} & {"URL-07", "URL-13", "URL-14"})
