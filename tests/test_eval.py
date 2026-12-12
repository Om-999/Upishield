"""Unit tests for eval.evaluate."""

from pathlib import Path
import socket
from unittest.mock import patch

import pytest

from engine.models import AnalysisResult, Finding
from eval.evaluate import compute_metrics, evaluate_apks, evaluate_urls, print_report


def test_compute_metrics() -> None:
    metrics = compute_metrics([1, 1, 0, 0], [1, 0, 1, 0])
    assert metrics["tp"] == 1
    assert metrics["fn"] == 1
    assert metrics["fp"] == 1
    assert metrics["tn"] == 1
    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 0.5
    assert metrics["accuracy"] == 0.5


def test_evaluate_urls_offline_on_dataset() -> None:
    csv_path = Path(__file__).resolve().parent.parent / "eval" / "urls.csv"
    addr_entry = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
    with patch("engine.url_analyzer.socket.getaddrinfo", return_value=addr_entry):
        metrics, rows = evaluate_urls(csv_path, threshold=30, offline=True)
    assert metrics["total"] >= 50
    assert len(rows) == metrics["total"]
    assert metrics["precision"] >= 0.9
    assert metrics["recall"] >= 0.85


def test_evaluate_apks_with_mocked_analyzer(tmp_path: Path) -> None:
    benign_dir = tmp_path / "benign"
    malicious_dir = tmp_path / "malicious"
    benign_dir.mkdir()
    malicious_dir.mkdir()

    (benign_dir / "safe.apk").write_bytes(b"safe")
    (malicious_dir / "scam.apk").write_bytes(b"scam")

    def _fake_analyze_apk(path: Path) -> AnalysisResult:
        if path.name == "scam.apk":
            return AnalysisResult(
                target_type="apk",
                target="com.scam.app",
                score=70,
                level="High risk",
                findings=[
                    Finding(
                        rule_id="APK-12",
                        title="VT flagged",
                        severity="high",
                        points=30,
                        explanation="Flagged",
                    )
                ],
                details={},
                summary="High risk",
            )
        return AnalysisResult(
            target_type="apk",
            target="com.safe.app",
            score=0,
            level="Low risk",
            findings=[],
            details={},
            summary="Low risk",
        )

    with patch("eval.evaluate.analyze_apk", side_effect=_fake_analyze_apk):
        metrics, rows = evaluate_apks(tmp_path, threshold=30)

    assert metrics["total"] == 2
    assert metrics["tp"] == 1
    assert metrics["tn"] == 1
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert any(r["vt"] == "flagged" for r in rows)


def test_evaluate_apks_reports_unverified_breakdown(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    benign_dir = tmp_path / "benign"
    malicious_dir = tmp_path / "malicious"
    benign_dir.mkdir()
    malicious_dir.mkdir()

    (benign_dir / "unverified_benign.apk").write_bytes(b"b1")
    (benign_dir / "safe_benign.apk").write_bytes(b"b2")
    (malicious_dir / "scam.apk").write_bytes(b"m1")

    def _fake_analyze_apk(path: Path) -> AnalysisResult:
        if path.name == "unverified_benign.apk":
            return AnalysisResult(
                target_type="apk",
                target="com.kotak.app",
                score=48,
                level="Unverified",
                findings=[],
                details={},
                summary="Unverified",
            )
        if path.name == "scam.apk":
            return AnalysisResult(
                target_type="apk",
                target="com.scam.app",
                score=70,
                level="High risk",
                findings=[],
                details={},
                summary="High risk",
            )
        return AnalysisResult(
            target_type="apk",
            target="com.safe.app",
            score=0,
            level="Low risk",
            findings=[],
            details={},
            summary="Low risk",
        )

    with patch("eval.evaluate.analyze_apk", side_effect=_fake_analyze_apk):
        metrics, rows = evaluate_apks(tmp_path, threshold=30)

    # Default: Unverified (score 48 >= 30) is counted as flagged -> 1 FP.
    assert metrics["tp"] == 1
    assert metrics["fp"] == 1
    assert metrics["tn"] == 1

    # Unverified treated as NOT flagged -> 0 FP, 2 TN.
    alt = metrics["unverified_not_flagged"]
    assert alt["tp"] == 1
    assert alt["fp"] == 0
    assert alt["tn"] == 2
    assert alt["accuracy"] == 1.0

    assert metrics["unverified_count"] == 1
    assert metrics["unverified_share"] == pytest.approx(1 / 3)

    print_report("APK Evaluation", metrics, rows, include_vt=True)
    out = capsys.readouterr().out
    assert "default: Unverified counted as flagged" in out
    assert "Unverified treated as NOT flagged" in out
    assert "Unverified APKs: 1/3 (33.3%)" in out
