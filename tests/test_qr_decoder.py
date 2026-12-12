"""Unit tests for engine.qr_decoder."""

from datetime import datetime, timedelta, timezone
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import cv2
import numpy as np
import pytest

from engine.qr_decoder import (
    analyze_qr_bytes,
    analyze_qr_payload,
    decode_qr_bytes,
)


@pytest.fixture(autouse=True)
def _mock_url_network_and_whois():
    """Prevent real network/WHOIS calls when QR routes to analyze_url."""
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


def _make_qr_png_bytes(payload: str) -> bytes:
    """Generate a padded PNG QR code image using OpenCV."""
    encoder = cv2.QRCodeEncoder_create()
    matrix = encoder.encode(payload)
    bordered = cv2.copyMakeBorder(
        matrix, 20, 20, 20, 20, cv2.BORDER_CONSTANT, value=255
    )
    resized = cv2.resize(
        bordered, (300, 300), interpolation=cv2.INTER_NEAREST
    )
    ok, encoded = cv2.imencode(".png", resized)
    assert ok
    return encoded.tobytes()


def test_decode_and_analyze_qr_upi_image() -> None:
    payload = "upi://pay?pa=9876543210@ybl&pn=Paytm%20Cashback&am=2000&tn=Claim%20reward"
    png_bytes = _make_qr_png_bytes(payload)

    assert decode_qr_bytes(png_bytes) == payload

    result = analyze_qr_bytes(png_bytes)
    assert result.target_type == "upi"
    assert result.details["routed_to"] == "upi"
    assert result.details["qr_payload"] == payload
    assert result.score >= 30


def test_analyze_qr_payload_routes_url() -> None:
    result = analyze_qr_payload("http://example.xyz/kyc")
    assert result.target_type == "url"
    assert result.details["routed_to"] == "url"
    assert {f.rule_id for f in result.findings} >= {"URL-06", "URL-07", "URL-08"}


def test_analyze_qr_payload_unknown() -> None:
    result = analyze_qr_payload("WIFI:S:CafeGuest;T:WPA;P:secret123;;")
    assert result.target_type == "qr"
    assert result.details["routed_to"] == "unknown"
    assert result.score == 0
    assert result.level == "Low risk"
    assert "unknown qr payload" in result.summary.lower()


def test_decode_qr_bytes_errors() -> None:
    with pytest.raises(ValueError):
        decode_qr_bytes(b"")

    with pytest.raises(ValueError):
        decode_qr_bytes(b"not-an-image")

    blank = np.full((100, 100, 3), 255, dtype=np.uint8)
    _, blank_png = cv2.imencode(".png", blank)
    with pytest.raises(ValueError):
        decode_qr_bytes(blank_png.tobytes())


@pytest.mark.parametrize(
    "payload",
    [
        "sms:+910000000000?body=ACTIVATE",
        "smsto:+910000000000:ACTIVATE",
        "mms:+910000000000?body=VERIFY",
        "mmsto:+910000000000:VERIFY",
        "intent://scan/#Intent;scheme=upi;end",
        "   SMSTO:+910000000000:ACTIVATE",
    ],
)
def test_qr01_action_schemes_fire_and_reach_suspicious(payload: str) -> None:
    result = analyze_qr_payload(payload)
    assert result.target_type == "qr"
    assert result.score == 35
    assert result.level == "Suspicious"
    qr01 = [f for f in result.findings if f.rule_id == "QR-01"]
    assert len(qr01) == 1
    assert qr01[0].points == 35
    assert qr01[0].severity == "high"
    assert "does not make a payment" in qr01[0].explanation


@pytest.mark.parametrize(
    "payload",
    [
        "tel:+910000000000",
        "mailto:support@example.com",
        "WIFI:S:CafeGuest;T:WPA;P:secret123;;",
        "geo:12.9716,77.5946",
    ],
)
def test_qr00_other_schemes_zero_points_no_qr01(payload: str) -> None:
    result = analyze_qr_payload(payload)
    assert result.target_type == "qr"
    assert result.score == 0
    assert result.level == "Low risk"
    rule_ids = [f.rule_id for f in result.findings]
    assert rule_ids == ["QR-00"]
    assert result.findings[0].points == 0
    assert result.findings[0].explanation == "This QR code contains content we cannot check."


def test_plain_text_payload_no_qr00() -> None:
    result = analyze_qr_payload("hello world")
    assert result.target_type == "qr"
    assert result.details["routed_to"] == "unknown"
    assert result.score == 0
    assert result.level == "Low risk"
    assert result.findings == []
    assert "unknown qr payload" in result.summary.lower()


def test_https_and_upi_payloads_unaffected() -> None:
    https_res = analyze_qr_payload("https://www.phonepe.com/terms-conditions")
    assert https_res.target_type == "url"
    assert https_res.details["routed_to"] == "url"
    assert not any(f.rule_id in {"QR-00", "QR-01"} for f in https_res.findings)

    upi_res = analyze_qr_payload("upi://pay?pa=shop@okaxis&pn=Demo%20Shop&cu=INR")
    assert upi_res.target_type == "upi"
    assert upi_res.details["routed_to"] == "upi"
    assert not any(f.rule_id in {"QR-00", "QR-01"} for f in upi_res.findings)
