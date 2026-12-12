"""Unit tests for engine.upi_analyzer (UPI-00 through UPI-07)."""

from datetime import datetime, timedelta, timezone
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from engine.upi_analyzer import (
    analyze_upi,
    check_brand_impersonation_personal_vpa,
    check_duplicate_critical_params,
    check_high_amount,
    check_invalid_vpa,
    check_non_inr_currency,
    check_prefilled_amount_with_urgency,
    check_unknown_psp_handle,
    check_upi_always_warning,
    parse_upi_uri,
)


@pytest.fixture(autouse=True)
def _mock_url_network_and_whois():
    """Prevent real network/WHOIS calls when UPI-06 invokes analyze_url."""
    resp = MagicMock()
    resp.status_code = 200
    resp.headers = {}
    cm = MagicMock()
    cm.__enter__.return_value = resp
    cm.__exit__.return_value = False

    mock_client = MagicMock()
    mock_client.stream.return_value = cm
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


def test_upi00_always_shown() -> None:
    parsed = parse_upi_uri("upi://pay?pa=shop@ybl&pn=Local%20Shop")
    finding = check_upi_always_warning(parsed)
    assert finding.rule_id == "UPI-00"
    assert finding.points == 0
    assert "never need to scan or enter your pin to receive money" in finding.explanation.lower()


def test_upi01_invalid_vpa_positive() -> None:
    for bad_uri in [
        "upi://pay?pn=Test",
        "upi://pay?pa=not-a-vpa&pn=Test",
        "upi://pay?pa=a@b&pn=Test",
    ]:
        finding = check_invalid_vpa(parse_upi_uri(bad_uri))
        assert finding is not None
        assert finding.rule_id == "UPI-01"
        assert finding.points == 20


def test_upi01_valid_vpa_negative() -> None:
    assert check_invalid_vpa(parse_upi_uri("upi://pay?pa=kirana.store@ybl")) is None


def test_upi02_unknown_psp_handle_positive() -> None:
    finding = check_unknown_psp_handle(parse_upi_uri("upi://pay?pa=user@unknownpsp"))
    assert finding is not None
    assert finding.rule_id == "UPI-02"
    assert finding.points == 15


def test_upi02_known_psp_handle_negative() -> None:
    assert check_unknown_psp_handle(parse_upi_uri("upi://pay?pa=user@oksbi")) is None
    assert check_unknown_psp_handle(parse_upi_uri("upi://pay?pa=user@paytm")) is None


def test_upi03_brand_name_with_personal_vpa_positive() -> None:
    finding = check_brand_impersonation_personal_vpa(
        parse_upi_uri("upi://pay?pa=9876543210@ybl&pn=PhonePe%20Refund%20Support")
    )
    assert finding is not None
    assert finding.rule_id == "UPI-03"
    assert finding.points == 30


def test_upi03_personal_name_with_personal_vpa_negative() -> None:
    assert (
        check_brand_impersonation_personal_vpa(
            parse_upi_uri("upi://pay?pa=9876543210@ybl&pn=Ramesh%20Sharma")
        )
        is None
    )


def test_upi04_prefilled_amount_with_urgency_positive() -> None:
    finding = check_prefilled_amount_with_urgency(
        parse_upi_uri("upi://pay?pa=user@ybl&am=1999&tn=Claim%20urgent%20cashback")
    )
    assert finding is not None
    assert finding.rule_id == "UPI-04"
    assert finding.points == 20


def test_upi04_prefilled_amount_benign_note_negative() -> None:
    assert (
        check_prefilled_amount_with_urgency(
            parse_upi_uri("upi://pay?pa=user@ybl&am=250&tn=Lunch%20split")
        )
        is None
    )


def test_upi05_high_amount_positive() -> None:
    finding = check_high_amount(parse_upi_uri("upi://pay?pa=user@ybl&am=10000"))
    assert finding is not None
    assert finding.rule_id == "UPI-05"
    assert finding.points == 10


def test_upi05_below_threshold_negative() -> None:
    assert check_high_amount(parse_upi_uri("upi://pay?pa=user@ybl&am=9999")) is None


def test_upi06_merges_embedded_url_findings() -> None:
    result = analyze_upi(
        "upi://pay?pa=shop@ybl&pn=Shop&url=http://192.168.1.10/kyc"
    )
    rule_ids = {f.rule_id for f in result.findings}
    assert "UPI-00" in rule_ids
    assert "URL-05" in rule_ids
    assert "URL-07" in rule_ids
    assert "URL-08" in rule_ids
    assert result.details["embedded_urls"] == ["http://192.168.1.10/kyc"]


def test_upi07_non_inr_currency_positive() -> None:
    finding = check_non_inr_currency(parse_upi_uri("upi://pay?pa=user@ybl&cu=USD"))
    assert finding is not None
    assert finding.rule_id == "UPI-07"
    assert finding.points == 15


def test_upi07_inr_or_omitted_negative() -> None:
    assert check_non_inr_currency(parse_upi_uri("upi://pay?pa=user@ybl&cu=INR")) is None
    assert check_non_inr_currency(parse_upi_uri("upi://pay?pa=user@ybl")) is None


def test_analyze_upi_benign() -> None:
    result = analyze_upi(
        "upi://pay?pa=chaisutta@okaxis&pn=Chai%20Point&am=45&cu=INR&tn=Tea"
    )
    assert result.target_type == "upi"
    assert result.score == 0
    assert result.level == "Low risk"
    assert [f.rule_id for f in result.findings] == ["UPI-00"]


def test_analyze_upi_high_risk_scam() -> None:
    result = analyze_upi(
        "upi://pay?pa=9876543210@scambank&pn=SBI%20Refund&am=15000&cu=INR&tn=Urgent%20KYC%20refund"
    )
    assert result.score >= 60
    assert result.level == "High risk"


def test_analyze_upi_invalid_scheme_raises() -> None:
    with pytest.raises(ValueError):
        analyze_upi("https://example.com")


@pytest.mark.parametrize(
    "uri",
    [
        "upi://pay?pa=shop@okaxis&pa=other@ybl&pn=Shop&cu=INR",
        "upi://pay?pa=shop@okaxis&pn=Shop&am=10&am=5000&cu=INR",
        "upi://pay?pa=shop@okaxis&pn=Shop&am=100&cu=INR&cu=USD",
    ],
)
def test_upi08_duplicate_critical_params_different_values(uri: str) -> None:
    parsed = parse_upi_uri(uri)
    finding = check_duplicate_critical_params(parsed)
    assert finding is not None
    assert finding.rule_id == "UPI-08"
    assert finding.points == 30
    assert finding.severity == "high"

    result = analyze_upi(uri)
    assert result.score >= 30
    assert result.level in {"Suspicious", "High risk"}
    assert "UPI-08" in {f.rule_id for f in result.findings}


def test_upi08_uses_first_value_for_other_rules() -> None:
    # First pa is valid known handle; second pa is invalid; UPI-01 must not fire.
    result = analyze_upi("upi://pay?pa=shop@okaxis&pa=notavpa&pn=Shop&cu=INR")
    rule_ids = {f.rule_id for f in result.findings}
    assert "UPI-08" in rule_ids
    assert "UPI-01" not in rule_ids
    assert result.details["pa"] == "shop@okaxis"


@pytest.mark.parametrize(
    "uri",
    [
        "upi://pay?pa=shop@okaxis&pa=SHOP%40OKAXIS&pn=Shop&cu=INR",
        "upi://pay?pa=shop@okaxis&pn=Shop&am=100&am=100&cu=INR&cu=inr",
        "upi://pay?pa=shop@okaxis&pn=Shop&am=100&cu=INR",
    ],
)
def test_upi08_same_or_single_value_negative(uri: str) -> None:
    assert check_duplicate_critical_params(parse_upi_uri(uri)) is None
    result = analyze_upi(uri)
    assert "UPI-08" not in {f.rule_id for f in result.findings}


def test_zero_point_findings_do_not_change_score() -> None:
    result = analyze_upi("upi://pay?pa=shop@okaxis&pn=Shop&am=50&cu=INR")
    assert all(f.points == 0 for f in result.findings)
    assert result.score == 0
    assert result.level == "Low risk"
