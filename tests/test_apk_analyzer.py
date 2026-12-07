"""Unit tests for engine.apk_analyzer (APK-01 through APK-12)."""

import hashlib
from pathlib import Path
from unittest.mock import MagicMock, patch
import xml.etree.ElementTree as ET

import pytest

from engine.apk_analyzer import (
    ApkMetadata,
    analyze_apk,
    analyze_apk_metadata,
    check_apk_accessibility_service,
    check_apk_brand_impersonation,
    check_apk_cert_mismatch,
    check_apk_contacts_call_log,
    check_apk_debug_or_unsigned,
    check_apk_device_admin,
    check_apk_excessive_dangerous_permissions,
    check_apk_install_packages,
    check_apk_overlay_permission,
    check_apk_sms_permissions,
    check_apk_suspicious_strings,
    check_virustotal_hash,
)


def _base_meta(**overrides) -> ApkMetadata:
    defaults = {
        "file_path": "app.apk",
        "file_sha256": "a" * 64,
        "package_name": "com.example.safeapp",
        "version_name": "1.0.0",
        "version_code": "1",
        "app_label": "Safe Utility",
        "permissions": ["android.permission.INTERNET"],
        "cert_sha256_list": ["b" * 64],
        "is_signed": True,
        "is_debug_cert": False,
        "has_accessibility_service": False,
        "has_device_admin": False,
        "strings": ["https://example.org/api"],
    }
    defaults.update(overrides)
    return ApkMetadata(**defaults)


# --- APK-01: Brand impersonation ---


def test_apk01_brand_impersonation_positive() -> None:
    meta = _base_meta(app_label="PhonePe KYC Update", package_name="com.evil.kyc")
    finding = check_apk_brand_impersonation(meta)
    assert finding is not None
    assert finding.rule_id == "APK-01"
    assert finding.points == 35


def test_apk01_official_package_negative() -> None:
    meta = _base_meta(app_label="PhonePe", package_name="com.phonepe.app")
    assert check_apk_brand_impersonation(meta) is None


# --- APK-02: Signing cert mismatch ---


def test_apk02_cert_mismatch_positive() -> None:
    mock_brands = {
        "PhonePe": {
            "packages": {"com.phonepe.app": ["1" * 64]},
            "keywords": ["phonepe"],
        }
    }
    meta = _base_meta(
        package_name="com.phonepe.app",
        app_label="PhonePe",
        cert_sha256_list=["2" * 64],
    )
    with patch("engine.apk_analyzer.load_apk_brands_config", return_value=mock_brands):
        finding = check_apk_cert_mismatch(meta)

    assert finding is not None
    assert finding.rule_id == "APK-02"
    assert finding.points == 50


def test_apk02_cert_match_negative() -> None:
    mock_brands = {
        "PhonePe": {
            "packages": {"com.phonepe.app": ["1" * 64]},
            "keywords": ["phonepe"],
        }
    }
    meta = _base_meta(
        package_name="com.phonepe.app",
        app_label="PhonePe",
        cert_sha256_list=["1" * 64],
    )
    with patch("engine.apk_analyzer.load_apk_brands_config", return_value=mock_brands):
        assert check_apk_cert_mismatch(meta) is None


def test_apk02_no_reference_hash_returns_zero_point_info() -> None:
    mock_brands = {
        "PhonePe": {
            "packages": {"com.phonepe.app": []},
            "keywords": ["phonepe"],
        }
    }
    meta = _base_meta(
        package_name="com.phonepe.app",
        app_label="PhonePe",
        cert_sha256_list=["2" * 64],
    )
    with patch("engine.apk_analyzer.load_apk_brands_config", return_value=mock_brands):
        finding = check_apk_cert_mismatch(meta)

    assert finding is not None
    assert finding.rule_id == "APK-02"
    assert finding.points == 0
    assert finding.severity == "low"
    assert finding.title == "Cannot verify signing certificate (no reference hash available)"


# --- APK-03: SMS permissions ---


def test_apk03_sms_permissions_positive() -> None:
    meta = _base_meta(permissions=["android.permission.READ_SMS"])
    finding = check_apk_sms_permissions(meta)
    assert finding is not None
    assert finding.rule_id == "APK-03"
    assert finding.points == 15


def test_apk03_sms_permissions_negative() -> None:
    assert check_apk_sms_permissions(_base_meta()) is None


# --- APK-04: Accessibility Service ---


def test_apk04_accessibility_positive() -> None:
    finding = check_apk_accessibility_service(_base_meta(has_accessibility_service=True))
    assert finding is not None
    assert finding.rule_id == "APK-04"
    assert finding.points == 20


def test_apk04_accessibility_negative() -> None:
    assert check_apk_accessibility_service(_base_meta()) is None


# --- APK-05: Device Admin ---


def test_apk05_device_admin_positive() -> None:
    finding = check_apk_device_admin(_base_meta(has_device_admin=True))
    assert finding is not None
    assert finding.rule_id == "APK-05"
    assert finding.points == 15


def test_apk05_device_admin_negative() -> None:
    assert check_apk_device_admin(_base_meta()) is None


# --- APK-06: SYSTEM_ALERT_WINDOW ---


def test_apk06_overlay_positive() -> None:
    meta = _base_meta(permissions=["android.permission.SYSTEM_ALERT_WINDOW"])
    finding = check_apk_overlay_permission(meta)
    assert finding is not None
    assert finding.rule_id == "APK-06"
    assert finding.points == 10


def test_apk06_overlay_negative() -> None:
    assert check_apk_overlay_permission(_base_meta()) is None


# --- APK-07: REQUEST_INSTALL_PACKAGES ---


def test_apk07_install_packages_positive() -> None:
    meta = _base_meta(permissions=["android.permission.REQUEST_INSTALL_PACKAGES"])
    finding = check_apk_install_packages(meta)
    assert finding is not None
    assert finding.rule_id == "APK-07"
    assert finding.points == 8


def test_apk07_install_packages_negative() -> None:
    assert check_apk_install_packages(_base_meta()) is None


# --- APK-08: READ_CONTACTS / READ_CALL_LOG ---


def test_apk08_contacts_positive() -> None:
    meta = _base_meta(permissions=["android.permission.READ_CALL_LOG"])
    finding = check_apk_contacts_call_log(meta)
    assert finding is not None
    assert finding.rule_id == "APK-08"
    assert finding.points == 8


def test_apk08_contacts_negative() -> None:
    assert check_apk_contacts_call_log(_base_meta()) is None


# --- APK-09: Suspicious hardcoded strings ---


def test_apk09_suspicious_strings_positive() -> None:
    for endpoint in [
        "https://api.telegram.org/bot123456:ABC/sendMessage",
        "https://45.133.1.10:8080/upload",
        "http://c2.evil-server.com/collect",
    ]:
        finding = check_apk_suspicious_strings(_base_meta(strings=[endpoint]))
        assert finding is not None
        assert finding.rule_id == "APK-09"
        assert finding.points == 15


def test_apk09_benign_strings_negative() -> None:
    meta = _base_meta(
        strings=[
            "http://schemas.android.com/apk/res/android",
            "https://api.bank.in/v1/status",
        ]
    )
    assert check_apk_suspicious_strings(meta) is None


# --- APK-10: Debug cert or unsigned ---


def test_apk10_unsigned_or_debug_positive() -> None:
    f_unsigned = check_apk_debug_or_unsigned(
        _base_meta(is_signed=False, cert_sha256_list=[])
    )
    assert f_unsigned is not None
    assert f_unsigned.rule_id == "APK-10"
    assert f_unsigned.points == 10

    f_debug = check_apk_debug_or_unsigned(_base_meta(is_debug_cert=True))
    assert f_debug is not None
    assert f_debug.rule_id == "APK-10"


def test_apk10_release_signed_negative() -> None:
    assert check_apk_debug_or_unsigned(_base_meta()) is None


# --- APK-11: >= 6 dangerous permissions ---


def test_apk11_dangerous_permissions_positive() -> None:
    perms = [
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_PHONE_STATE",
        "android.permission.CALL_PHONE",
        "android.permission.READ_EXTERNAL_STORAGE",
    ]
    finding = check_apk_excessive_dangerous_permissions(_base_meta(permissions=perms))
    assert finding is not None
    assert finding.rule_id == "APK-11"
    assert finding.points == 10


def test_apk11_excludes_already_scored_permissions() -> None:
    perms = [
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.READ_CALL_LOG",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.CAMERA",
    ]
    assert check_apk_excessive_dangerous_permissions(_base_meta(permissions=perms)) is None


def test_apk11_few_dangerous_permissions_negative() -> None:
    perms = ["android.permission.CAMERA", "android.permission.INTERNET"]
    assert check_apk_excessive_dangerous_permissions(_base_meta(permissions=perms)) is None


# --- APK-12: VirusTotal hash lookup ---


def test_apk12_no_api_key_returns_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    assert (
        check_virustotal_hash(_base_meta(), cache_file=tmp_path / "vt.json")
        is None
    )


def test_apk12_virustotal_flagged_and_cached(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("VT_API_KEY", "test-key")
    cache_file = tmp_path / "vt_cache.json"

    vt_resp = MagicMock()
    vt_resp.status_code = 200
    vt_resp.json.return_value = {
        "data": {"attributes": {"last_analysis_stats": {"malicious": 12}}}
    }
    mock_client = MagicMock()
    mock_client.get.return_value = vt_resp
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    with patch("engine.apk_analyzer.httpx.Client", return_value=mock_client_cm):
        finding = check_virustotal_hash(_base_meta(), cache_file=cache_file)
        # Second call should use disk cache without hitting httpx again.
        finding_cached = check_virustotal_hash(_base_meta(), cache_file=cache_file)

    assert finding is not None
    assert finding.rule_id == "APK-12"
    assert finding.points == 30
    assert finding_cached is not None
    assert mock_client.get.call_count == 1


def test_apk12_virustotal_clean_negative(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("VT_API_KEY", "test-key")
    vt_resp = MagicMock()
    vt_resp.status_code = 200
    vt_resp.json.return_value = {
        "data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}
    }
    mock_client = MagicMock()
    mock_client.get.return_value = vt_resp
    mock_client_cm = MagicMock()
    mock_client_cm.__enter__.return_value = mock_client
    mock_client_cm.__exit__.return_value = False

    with patch("engine.apk_analyzer.httpx.Client", return_value=mock_client_cm):
        assert check_virustotal_hash(_base_meta(), cache_file=tmp_path / "vt.json") is None


# --- End-to-end analyze_apk & details ---


def test_analyze_apk_with_mocked_androguard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    apk_file = tmp_path / "fake_sbi.apk"
    apk_bytes = b"PK\x03\x04dummy-apk-content"
    apk_file.write_bytes(apk_bytes)
    expected_sha = hashlib.sha256(apk_bytes).hexdigest()

    manifest_xml = ET.fromstring(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        "  <application>"
        '    <service android:name=".AccSvc" android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE" />'
        "  </application>"
        "</manifest>"
    )

    mock_apk = MagicMock()
    mock_apk.get_package.return_value = "com.fake.sbi"
    mock_apk.get_androidversion_name.return_value = "2.1"
    mock_apk.get_androidversion_code.return_value = "21"
    mock_apk.get_app_name.return_value = "SBI YONO Update"
    mock_apk.get_permissions.return_value = [
        "android.permission.READ_SMS",
        "android.permission.SYSTEM_ALERT_WINDOW",
    ]
    mock_apk.get_certificates_der_v3.return_value = [b"dummy-cert"]
    mock_apk.get_certificates_der_v2.return_value = []
    mock_apk.get_certificates_der_v1.return_value = []
    mock_apk.get_android_manifest_xml.return_value = manifest_xml
    mock_apk.get_all_dex.return_value = [b"https://api.telegram.org/bot999:XYZ/send"]

    with patch("engine.apk_analyzer.APK", return_value=mock_apk):
        result = analyze_apk(apk_file)

    assert result.target_type == "apk"
    assert result.score >= 60
    assert result.level == "High risk"
    assert result.details["package_name"] == "com.fake.sbi"
    assert result.details["version"] == "2.1"
    assert result.details["app_label"] == "SBI YONO Update"
    assert result.details["file_sha256"] == expected_sha
    assert result.details["signing_cert_sha256"] == hashlib.sha256(b"dummy-cert").hexdigest()
    assert result.details["permissions"] == [
        "android.permission.READ_SMS",
        "android.permission.SYSTEM_ALERT_WINDOW",
    ]
    assert {"APK-01", "APK-03", "APK-04", "APK-06", "APK-09"} <= {
        f.rule_id for f in result.findings
    }


def test_analyze_apk_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        analyze_apk(tmp_path / "does_not_exist.apk")


def test_analyze_apk_metadata_benign(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    result = analyze_apk_metadata(_base_meta())
    assert result.score == 0
    assert result.level == "Low risk"
    assert result.findings == []
