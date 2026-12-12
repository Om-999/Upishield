"""Unit tests for eval.run_upi_scenarios using in-memory fake data and a fake analyzer."""

import csv
from pathlib import Path

import pytest

from engine.models import AnalysisResult, Finding, RiskLevel
from eval import run_upi_scenarios as runner


def _make_result(
    payload: str,
    level: RiskLevel,
    score: int,
    findings: list[tuple[str, int]],
) -> AnalysisResult:
    """Build a minimal AnalysisResult for tests."""
    return AnalysisResult(
        target_type="qr",
        target=payload,
        score=score,
        level=level,
        findings=[
            Finding(
                rule_id=rule_id,
                title=f"Rule {rule_id}",
                severity="low" if points == 0 else "medium",
                points=points,
                explanation="test finding",
            )
            for rule_id, points in findings
        ],
        details={},
        summary="test summary",
    )


def _scenario(
    scenario_id: str = "T01",
    status: str = "expect",
    payload: str = "upi://pay?pa=test@okaxis",
    min_level: str = "Low risk",
    max_level: str = "High risk",
    must_fire: str = "",
    must_not_fire: str = "",
) -> dict[str, str]:
    """Create a single in-memory scenario row."""
    return {
        "id": scenario_id,
        "status": status,
        "payload": payload,
        "min_level": min_level,
        "max_level": max_level,
        "must_fire": must_fire,
        "must_not_fire": must_not_fire,
        "pattern": "test",
    }


def test_level_range_check() -> None:
    scenarios = [
        _scenario(
            scenario_id="L_OK",
            payload="ok",
            min_level="Suspicious",
            max_level="High risk",
        ),
        _scenario(
            scenario_id="L_LOW",
            payload="too_low",
            min_level="Suspicious",
            max_level="High risk",
        ),
        _scenario(
            scenario_id="L_HIGH",
            payload="too_high",
            min_level="Low risk",
            max_level="Low risk",
        ),
    ]

    def fake_analyzer(payload: str) -> AnalysisResult:
        if payload == "ok":
            return _make_result(payload, "Suspicious", 35, [("UPI-03", 35)])
        if payload == "too_low":
            return _make_result(payload, "Low risk", 10, [("UPI-05", 10)])
        return _make_result(payload, "High risk", 70, [("UPI-03", 30), ("UPI-04", 40)])

    outcomes, totals = runner.run_scenarios(scenarios, analyzer=fake_analyzer)

    assert outcomes[0].result == "PASS"
    assert outcomes[0].reason == ""

    assert outcomes[1].result == "FAIL"
    assert "level Low risk below min Suspicious" in outcomes[1].reason

    assert outcomes[2].result == "FAIL"
    assert "level High risk above max Low risk" in outcomes[2].reason

    assert totals == {"PASS": 1, "FAIL": 2, "GAP": 0, "GAP-CLOSED": 0}


def test_must_fire_missing() -> None:
    scenarios = [
        _scenario(
            scenario_id="MF01",
            payload="p1",
            min_level="Suspicious",
            max_level="High risk",
            must_fire="UPI-03;UPI-04",
        )
    ]

    def fake_analyzer(payload: str) -> AnalysisResult:
        return _make_result(payload, "Suspicious", 30, [("UPI-03", 30)])

    outcomes, totals = runner.run_scenarios(scenarios, analyzer=fake_analyzer)

    assert outcomes[0].result == "FAIL"
    assert "missing UPI-04" in outcomes[0].reason
    assert totals["FAIL"] == 1


def test_must_not_fire_triggered() -> None:
    scenarios = [
        _scenario(
            scenario_id="MNF01",
            payload="p1",
            min_level="Low risk",
            max_level="Low risk",
            must_not_fire="UPI-03;UPI-04",
        )
    ]

    def fake_analyzer(payload: str) -> AnalysisResult:
        return _make_result(payload, "Low risk", 25, [("UPI-03", 25)])

    outcomes, totals = runner.run_scenarios(scenarios, analyzer=fake_analyzer)

    assert outcomes[0].result == "FAIL"
    assert "unexpected UPI-03" in outcomes[0].reason
    assert totals["FAIL"] == 1


def test_zero_point_finding_not_counted_as_fired() -> None:
    scenarios = [
        _scenario(
            scenario_id="Z_MNF",
            payload="zero_only",
            min_level="Low risk",
            max_level="Low risk",
            must_not_fire="UPI-00;URL-09;BANK-IN",
        ),
        _scenario(
            scenario_id="Z_MF",
            payload="zero_only",
            min_level="Low risk",
            max_level="Low risk",
            must_fire="UPI-00",
        ),
    ]

    def fake_analyzer(payload: str) -> AnalysisResult:
        return _make_result(
            payload,
            "Low risk",
            0,
            [("UPI-00", 0), ("URL-09", 0), ("BANK-IN", 0)],
        )

    outcomes, totals = runner.run_scenarios(scenarios, analyzer=fake_analyzer)

    assert outcomes[0].fired_rules == []
    assert outcomes[0].result == "PASS"

    assert outcomes[1].fired_rules == []
    assert outcomes[1].result == "FAIL"
    assert "missing UPI-00" in outcomes[1].reason
    assert totals == {"PASS": 1, "FAIL": 1, "GAP": 0, "GAP-CLOSED": 0}


def test_known_gap_handling() -> None:
    scenarios = [
        _scenario(
            scenario_id="G_FAIL",
            status="known_gap",
            payload="still_gap",
            min_level="Suspicious",
            max_level="High risk",
        ),
        _scenario(
            scenario_id="G_PASS",
            status="known_gap",
            payload="now_fixed",
            min_level="Suspicious",
            max_level="High risk",
        ),
    ]

    def fake_analyzer(payload: str) -> AnalysisResult:
        if payload == "still_gap":
            return _make_result(payload, "Low risk", 0, [("QR-00", 0)])
        return _make_result(payload, "Suspicious", 40, [("UPI-08", 40)])

    outcomes, totals = runner.run_scenarios(scenarios, analyzer=fake_analyzer)

    assert outcomes[0].result == "GAP"
    assert "level Low risk below min Suspicious" in outcomes[0].reason
    assert outcomes[1].result == "GAP-CLOSED"
    assert outcomes[1].reason == ""
    assert totals == {"PASS": 0, "FAIL": 0, "GAP": 1, "GAP-CLOSED": 1}


def test_exception_counted_as_fail() -> None:
    scenarios = [_scenario(scenario_id="EXC01", status="expect", payload="boom")]

    def fake_analyzer(_payload: str) -> AnalysisResult:
        raise ValueError("malformed input")

    outcomes, totals = runner.run_scenarios(scenarios, analyzer=fake_analyzer)

    assert outcomes[0].result == "FAIL"
    assert outcomes[0].level == "ERROR"
    assert outcomes[0].score is None
    assert outcomes[0].fired_rules == []
    assert "exception: ValueError: malformed input" in outcomes[0].reason
    assert totals["FAIL"] == 1


def test_main_exit_codes_and_output_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    csv_path = tmp_path / "fake_scenarios.csv"
    out_path = tmp_path / "results.txt"

    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "id",
                "status",
                "payload",
                "min_level",
                "max_level",
                "must_fire",
                "must_not_fire",
                "pattern",
            ],
        )
        writer.writeheader()
        writer.writerow(
            _scenario(
                scenario_id="F1",
                status="expect",
                payload="bad",
                min_level="Suspicious",
                max_level="High risk",
            )
        )
        writer.writerow(
            _scenario(
                scenario_id="G1",
                status="known_gap",
                payload="gap",
                min_level="Suspicious",
                max_level="High risk",
            )
        )

    def fake_analyzer(payload: str) -> AnalysisResult:
        return _make_result(payload, "Low risk", 0, [("UPI-00", 0)])

    monkeypatch.setattr(runner, "analyze_qr_payload", fake_analyzer)

    exit_code = runner.main(["--input", str(csv_path), "--output", str(out_path)])
    assert exit_code == 1
    written = out_path.read_text(encoding="utf-8")
    assert "F1" in written
    assert "FAIL" in written
    assert "GAP" in written
    assert "Totals: PASS=0  FAIL=1  GAP=1  GAP-CLOSED=0" in written
