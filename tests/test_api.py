"""Unit tests for api.main FastAPI endpoints."""

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import xml.etree.ElementTree as ET

import cv2
from fastapi.testclient import TestClient
import pytest

from api.main import MAX_APK_BYTES, MAX_QR_BYTES, app, reset_rate_limiter

client = TestClient(app)


@pytest.fixture(autouse=True)
def _mock_network_and_whois():
    """Prevent real network or WHOIS calls during API tests."""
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
        reset_rate_limiter()
        yield


def test_health_endpoint() -> None:
    resp = client.get("/health", headers={"Origin": "http://localhost:8501"})
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:8501"

    disallowed = client.get("/health", headers={"Origin": "https://evil.example"})
    assert disallowed.status_code == 200
    assert "access-control-allow-origin" not in disallowed.headers


def test_analyze_url_endpoint() -> None:
    resp = client.post("/analyze/url", json={"url": "http://example.xyz/kyc"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["target_type"] == "url"
    assert data["score"] == 30
    assert data["level"] == "Suspicious"


def test_analyze_upi_endpoint() -> None:
    resp = client.post(
        "/analyze/upi",
        json={"upi_uri": "upi://pay?pa=9876543210@ybl&pn=SBI%20Refund&am=15000"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["target_type"] == "upi"
    assert data["score"] >= 30


def test_analyze_upi_endpoint_invalid_returns_400() -> None:
    resp = client.post("/analyze/upi", json={"upi_uri": "https://not-upi.com"})
    assert resp.status_code == 400


def test_analyze_qr_endpoint() -> None:
    encoder = cv2.QRCodeEncoder_create()
    matrix = encoder.encode("upi://pay?pa=shop@okaxis&pn=Shop&am=50")
    bordered = cv2.copyMakeBorder(
        matrix, 20, 20, 20, 20, cv2.BORDER_CONSTANT, value=255
    )
    resized = cv2.resize(bordered, (300, 300), interpolation=cv2.INTER_NEAREST)
    _, png = cv2.imencode(".png", resized)

    resp = client.post(
        "/analyze/qr",
        files={"file": ("qr.png", png.tobytes(), "image/png")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["target_type"] == "upi"
    assert data["details"]["routed_to"] == "upi"


def test_analyze_apk_endpoint_and_temp_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    manifest_xml = ET.fromstring(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"/>'
    )
    mock_apk = MagicMock()
    mock_apk.get_package.return_value = "com.example.demo"
    mock_apk.get_androidversion_name.return_value = "1.0"
    mock_apk.get_androidversion_code.return_value = "1"
    mock_apk.get_app_name.return_value = "Demo"
    mock_apk.get_permissions.return_value = ["android.permission.READ_SMS"]
    mock_apk.get_certificates_der_v3.return_value = [b"cert"]
    mock_apk.get_certificates_der_v2.return_value = []
    mock_apk.get_certificates_der_v1.return_value = []
    mock_apk.get_android_manifest_xml.return_value = manifest_xml
    mock_apk.get_all_dex.return_value = []

    seen_paths: list[Path] = []

    def _fake_apk(path_str: str) -> MagicMock:
        seen_paths.append(Path(path_str))
        assert Path(path_str).exists()
        return mock_apk

    apk_bytes = b"PK\x03\x04fake-apk"
    with patch("engine.apk_analyzer.APK", side_effect=_fake_apk):
        resp = client.post(
            "/analyze/apk",
            files={"file": ("sample.apk", apk_bytes, "application/vnd.android.package-archive")},
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["target_type"] == "apk"
    assert data["details"]["file_sha256"] == hashlib.sha256(apk_bytes).hexdigest()
    assert len(seen_paths) == 1
    assert not seen_paths[0].exists()


def test_analyze_apk_empty_returns_400() -> None:
    resp = client.post(
        "/analyze/apk",
        files={"file": ("empty.apk", b"", "application/octet-stream")},
    )
    assert resp.status_code == 400


def test_analyze_apk_too_large_returns_413(monkeypatch: pytest.MonkeyPatch) -> None:
    assert MAX_APK_BYTES == 100 * 1024 * 1024
    monkeypatch.setattr("api.main.MAX_APK_BYTES", 10)
    resp = client.post(
        "/analyze/apk",
        files={"file": ("big.apk", b"x" * 20, "application/octet-stream")},
    )
    assert resp.status_code == 413


def test_analyze_qr_too_large_returns_413() -> None:
    oversized = b"x" * (MAX_QR_BYTES + 1)
    resp = client.post(
        "/analyze/qr",
        files={"file": ("big.png", oversized, "image/png")},
    )
    assert resp.status_code == 413


def test_analyze_qr_invalid_image_returns_400() -> None:
    resp = client.post(
        "/analyze/qr",
        files={"file": ("fake.png", b"not-a-real-image", "image/png")},
    )
    assert resp.status_code == 400


def test_rate_limit_31st_request_returns_429() -> None:
    reset_rate_limiter()
    for _ in range(30):
        resp = client.get("/health")
        assert resp.status_code == 200
    blocked = client.get("/health")
    assert blocked.status_code == 429
