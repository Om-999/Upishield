"""Unit tests for eval.evaluate."""

from pathlib import Path
import socket
from unittest.mock import patch

from engine.models import AnalysisResult, Finding
from eval.evaluate import compute_metrics, evaluate_apks, evaluate_urls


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
