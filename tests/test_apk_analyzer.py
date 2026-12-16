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
    assert finding.points == 60
    assert finding.severity == "high"
    assert "claims to be" in finding.title.lower()
    assert "different key" in finding.title.lower()


def test_apk02_cert_match_verified() -> None:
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
        finding = check_apk_cert_mismatch(meta)

    assert finding is not None
    assert finding.rule_id == "APK-02"
    assert finding.points == 0
    assert finding.severity == "info"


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
    ]:
        finding = check_apk_suspicious_strings(_base_meta(strings=[endpoint]))
        assert finding is not None
        assert finding.rule_id == "APK-09"
        assert finding.points == 15
        assert finding.severity == "high"
        assert finding.title == "Contains hard-coded IP or Telegram bot URLs"


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://10.0.2.2:8000",
        "http://192.168.1.4:8000",
        "http://10.10.1.5:80",
        "http://127.0.0.1:8080",
        "http://0.0.0.0:8000",
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/resolve",
        "https://[2001:4860:4860::8888]/resolve",
    ],
)
def test_apk09_non_global_and_dns_resolver_ips_are_zero_point_info(
    endpoint: str,
) -> None:
    meta = _base_meta(strings=[endpoint])
    finding = check_apk_suspicious_strings(meta)
    assert finding is not None
    assert finding.rule_id == "APK-09"
    assert finding.points == 0
    assert finding.severity == "info"
    assert finding.title == "Contains internal/non-routable IP URLs (informational)"

    res = analyze_apk_metadata(meta)
    assert res.score == 0
    assert endpoint in res.details["suspicious_urls"]


def test_apk09_public_non_allowlisted_ip_scores_15() -> None:
    finding = check_apk_suspicious_strings(
        _base_meta(strings=["http://93.184.216.34:8091/"])
    )
    assert finding is not None
    assert finding.rule_id == "APK-09"
    assert finding.points == 15
    assert finding.severity == "high"


def test_apk09_plain_http_domain_is_zero_point_info() -> None:
    finding = check_apk_suspicious_strings(
        _base_meta(strings=["http://some-domain.org/collect"])
    )
    assert finding is not None
    assert finding.rule_id == "APK-09"
    assert finding.points == 0
    assert finding.severity == "info"
    assert finding.title == "Contains non-HTTPS links (informational)"


def test_apk09_slf4j_ignored() -> None:
    assert (
        check_apk_suspicious_strings(
            _base_meta(strings=["http://www.slf4j.org/codes.html"])
        )
        is None
    )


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
    assert finding.points == 0
    assert finding.severity == "info"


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


def test_apk09_ignores_format_placeholders_and_namespace_allowlist() -> None:
    meta = _base_meta(
        strings=[
            "http://%s/%s",
            "http://%s/inspector/device?name=%s&profiling=%b",
            "http://schemas.android.com/apk/res/android",
            "http://www.android.com/",
            "http://ns.adobe.com/xap/1.0/",
            "http://dashif.org/guidelines/trickmode",
            "http://schemas.microsoft.com/DRM/2007/03/protocols/AcquireLicense",
            "http://www.w3.org/ns/ttml#parameter",
            "http://schemas.xmlsoap.org/soap/envelope/",
        ]
    )
    result = analyze_apk_metadata(meta)
    assert "APK-09" not in {f.rule_id for f in result.findings}
    assert result.details["suspicious_urls"] == []


def test_apk09_records_real_suspicious_urls_in_details() -> None:
    meta = _base_meta(strings=["http://evil-drop.example.com/collect"])
    result = analyze_apk_metadata(meta)
    assert "APK-09" in {f.rule_id for f in result.findings}
    assert result.details["suspicious_urls"] == ["http://evil-drop.example.com/collect"]


def test_unknown_package_behaviour_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    meta = _base_meta(
        package_name="com.unknown.utility",
        app_label="Random Utility",
        permissions=[
            "android.permission.READ_SMS",
            "android.permission.READ_CONTACTS",
        ],
        strings=["http://collect.some-domain.org/api"],
    )
    result = analyze_apk_metadata(meta)
    assert result.details["cert_verification"] == "unverifiable"
    by_id = {f.rule_id: f for f in result.findings}
    assert "APK-02" not in by_id
    assert by_id["APK-03"].points == 15
    assert by_id["APK-08"].points == 8
    assert by_id["APK-09"].points == 0
    assert by_id["APK-09"].severity == "info"
    assert result.score == 23
    assert result.level == "Low risk"


def test_bhim_legit_sample_verified_and_info_permissions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    legit_path = Path("samples/legit/in.org.npci.upiapp.apk")
    result = analyze_apk(legit_path)

    assert result.details["package_name"] == "in.org.npci.upiapp"
    assert result.details["cert_verification"] == "verified"
    assert result.level == "Low risk"
    assert result.score == 0

    by_id = {f.rule_id: f for f in result.findings}
    assert by_id["APK-02"].points == 0
    assert by_id["APK-02"].severity == "info"
    for rule_id in ("APK-03", "APK-08", "APK-09", "APK-11"):
        if rule_id in by_id:
            assert by_id[rule_id].points == 0
            assert by_id[rule_id].severity == "info"


def test_bhim_fake_resigned_sample_mismatch_high_risk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    fake_path = Path("samples/fake/in.org.npci.upiapp.fake.apk")
    result = analyze_apk(fake_path)

    assert result.details["package_name"] == "in.org.npci.upiapp"
    assert result.details["cert_verification"] == "mismatch"
    assert result.level == "High risk"
    assert result.score >= 60

    by_id = {f.rule_id: f for f in result.findings}
    assert by_id["APK-02"].points == 60
    assert by_id["APK-02"].severity == "high"
    assert "claims to be" in by_id["APK-02"].title.lower()
    assert "different key" in by_id["APK-02"].title.lower()


def test_verified_apk09_uses_neutral_title_while_unverified_keeps_warning_title(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    verified_meta = _base_meta(
        package_name="in.org.npci.upiapp",
        app_label="BHIM",
        cert_sha256_list=[
            "dfc31887e1b4c91ff18cc757de348beec88eae98500a5f7cc2c4095d4c27421a"
        ],
        strings=["http://45.133.1.10/info"],
    )
    verified_res = analyze_apk_metadata(verified_meta)
    verified_apk09 = next(f for f in verified_res.findings if f.rule_id == "APK-09")
    assert verified_apk09.points == 0
    assert verified_apk09.severity == "info"
    assert verified_apk09.title == "Contains non-HTTPS links (informational)"

    unverified_meta = _base_meta(
        package_name="com.unknown.app",
        app_label="Unknown App",
        strings=["http://45.133.1.10/info"],
    )
    unverified_res = analyze_apk_metadata(unverified_meta)
    unverified_apk09 = next(f for f in unverified_res.findings if f.rule_id == "APK-09")
    assert unverified_apk09.points == 15
    assert unverified_apk09.title == "Contains hard-coded IP or Telegram bot URLs"


def test_apk01_bhim_impersonation_scores_high_risk_and_real_bhim_does_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    fake_file = tmp_path / "fake_bhim.apk"
    fake_file.write_bytes(b"PK\x03\x04fake")

    mock_apk = MagicMock()
    mock_apk.get_package.return_value = "com.fake.bhim"
    mock_apk.get_androidversion_name.return_value = "1.0"
    mock_apk.get_androidversion_code.return_value = "1"
    mock_apk.get_app_name.return_value = "BHIM"
    mock_apk.get_permissions.return_value = [
        "android.permission.READ_SMS",
        "android.permission.SYSTEM_ALERT_WINDOW",
    ]
    mock_apk.get_certificates_der_v3.return_value = [b"throwaway-cert"]
    mock_apk.get_certificates_der_v2.return_value = []
    mock_apk.get_certificates_der_v1.return_value = []
    mock_apk.get_signature_names.return_value = []
    mock_apk.get_android_manifest_xml.return_value = None
    mock_apk.get_all_dex.return_value = [b"http://evil-drop.example.com/collect"]

    with patch("engine.apk_analyzer.APK", return_value=mock_apk):
        fake_result = analyze_apk(fake_file)

    assert "APK-01" in {f.rule_id for f in fake_result.findings}
    assert fake_result.level == "High risk"
    assert fake_result.score >= 60

    # Real BHIM package name must not trigger APK-01.
    real_meta = _base_meta(
        package_name="in.org.npci.upiapp",
        app_label="BHIM",
    )
    assert check_apk_brand_impersonation(real_meta) is None


def test_unverifiable_app_with_ip_apk09_stays_suspicious_not_unverified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    meta = _base_meta(
        package_name="com.msf.kbank.mobile",
        app_label="Kotak Bank",
        permissions=[
            "android.permission.READ_SMS",
            "android.permission.READ_CONTACTS",
        ],
        strings=["http://45.133.1.10/collect"],
    )
    result = analyze_apk_metadata(meta)
    assert result.details["cert_verification"] == "unverifiable"
    assert result.score == 38
    assert result.level == "Suspicious"


def test_unverifiable_app_with_only_permission_url_info_stays_low_risk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    meta = _base_meta(
        package_name="com.msf.kbank.mobile",
        app_label="Kotak Bank",
        permissions=[
            "android.permission.READ_SMS",
            "android.permission.READ_CONTACTS",
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_PHONE_STATE",
            "android.permission.CALL_PHONE",
            "android.permission.READ_EXTERNAL_STORAGE",
        ],
        strings=["http://api.some-domain.org/v1"],
    )
    result = analyze_apk_metadata(meta)
    assert result.details["cert_verification"] == "unverifiable"
    assert result.details["dangerous_permission_count"] == 6
    assert result.score == 23
    assert result.level == "Low risk"


def test_load_apk_brands_config_accepts_list_and_single_string_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    from engine.apk_analyzer import load_apk_brands_config

    fake_brands = tmp_path / "brands.json"
    fake_brands.write_text(
        json.dumps(
            {
                "BrandA": {
                    "packages": {
                        "com.a.one": "AB" * 32,
                        "com.a.two": ["CD" * 32, "EF" * 32],
                    },
                    "keywords": ["BrandA"],
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("engine.apk_analyzer.BRANDS_FILE", fake_brands)
    load_apk_brands_config.cache_clear()
    try:
        loaded = load_apk_brands_config()
        assert loaded["BrandA"]["packages"]["com.a.one"] == ["ab" * 32]
        assert loaded["BrandA"]["packages"]["com.a.two"] == ["cd" * 32, "ef" * 32]
    finally:
        load_apk_brands_config.cache_clear()


def test_tampered_samples_are_not_verified_and_high_risk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    tampered_files = sorted(Path("samples/tampered").glob("*.apk"))
    assert tampered_files
    for apk_path in tampered_files:
        result = analyze_apk(apk_path)
        assert result.details["cert_verification"] != "verified"
        assert result.details["cert_verification"] == "signature_invalid"
        assert result.level == "High risk"
        assert result.score >= 60


def test_repackaged_samples_are_high_risk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    repackaged_files = sorted(Path("samples/repackaged").glob("*.apk"))
    assert repackaged_files
    for apk_path in repackaged_files:
        result = analyze_apk(apk_path)
        assert result.details["cert_verification"] == "mismatch"
        assert result.level == "High risk"
        assert result.score >= 60


def test_verification_unavailable_returns_unverifiable_never_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from engine.apk_verifier import SignatureVerificationResult

    monkeypatch.delenv("VT_API_KEY", raising=False)
    dummy_apk = tmp_path / "bhim.apk"
    dummy_apk.write_bytes(b"PK\x03\x04dummy")

    mock_apk = MagicMock()
    mock_apk.get_package.return_value = "in.org.npci.upiapp"
    mock_apk.get_androidversion_name.return_value = "2.9.6"
    mock_apk.get_androidversion_code.return_value = "203000096"
    mock_apk.get_app_name.return_value = "BHIM"
    mock_apk.get_permissions.return_value = ["android.permission.READ_SMS"]
    mock_apk.get_certificates_der_v31.return_value = []
    mock_apk.get_certificates_der_v3.return_value = [b"cert"]
    mock_apk.get_certificates_der_v2.return_value = []
    mock_apk.get_certificates_der_v1.return_value = []
    mock_apk.get_signature_names.return_value = []
    mock_apk.get_android_manifest_xml.return_value = None
    mock_apk.get_all_dex.return_value = []

    with (
        patch("engine.apk_analyzer.APK", return_value=mock_apk),
        patch(
            "engine.apk_analyzer.verify_apk_signature",
            return_value=SignatureVerificationResult(
                status="unverifiable", reason="mocked unavailable"
            ),
        ),
    ):
        result = analyze_apk(dummy_apk)

    assert result.details["cert_verification"] == "unverifiable"
    assert result.details["cert_verification"] != "verified"


def test_signature_invalid_on_unknown_package_adds_info_finding_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    meta = _base_meta(
        package_name="com.unknown.app",
        app_label="Unknown App",
        signature_verification_status="invalid",
    )
    result = analyze_apk_metadata(meta)
    assert result.details["cert_verification"] == "signature_invalid"
    assert result.score == 0
    assert result.level == "Low risk"
    apk02 = next(f for f in result.findings if f.rule_id == "APK-02")
    assert apk02.points == 0
    assert apk02.severity == "info"
    assert apk02.title == "Signature does not verify"


def test_unverifiable_app_with_apk01_escalates_to_high_risk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    meta = _base_meta(
        package_name="com.fake.kotak",
        app_label="Kotak Bank",
        permissions=[
            "android.permission.READ_SMS",
            "android.permission.READ_CONTACTS",
        ],
        strings=["http://45.133.1.10/collect"],
    )
    result = analyze_apk_metadata(meta)
    assert result.details["cert_verification"] == "unverifiable"
    assert result.score == 73
    assert result.level == "High risk"


def test_unverifiable_app_with_low_score_stays_low_risk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VT_API_KEY", raising=False)
    meta = _base_meta(
        package_name="com.unknown.lowperm",
        app_label="Simple App",
        permissions=["android.permission.READ_SMS"],
    )
    result = analyze_apk_metadata(meta)
    assert result.details["cert_verification"] == "unverifiable"
    assert result.score == 15
    assert result.level == "Low risk"
