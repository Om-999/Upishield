"""Offline scenario runner for UPIShield QR/UPI payload analysis."""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from pathlib import Path
import sys
from typing import Callable, Iterable

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.models import AnalysisResult
from engine.qr_decoder import analyze_qr_payload
from eval.evaluate_real import offline_guard

DEFAULT_SCENARIOS_PATH = PROJECT_ROOT / "eval" / "upi_scenarios.csv"
DEFAULT_RESULTS_PATH = PROJECT_ROOT / "docs" / "RESULTS_UPI_SCENARIOS.txt"

LEVEL_ORDER: dict[str, int] = {
    "Low risk": 0,
    "Unverified": 1,
    "Suspicious": 2,
    "High risk": 3,
}


@dataclass(frozen=True)
class ScenarioOutcome:
    """Evaluation result for a single QR/UPI scenario."""

    scenario_id: str
    status: str
    level: str
    score: int | None
    fired_rules: list[str]
    result: str
    reason: str = ""


def _parse_rule_list(raw: str) -> list[str]:
    """Parse a semicolon-separated list of rule IDs."""
    return [part.strip() for part in raw.split(";") if part.strip()]


def load_scenarios(csv_path: Path) -> list[dict[str, str]]:
    """Load scenarios from a CSV file."""
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        return [dict(row) for row in reader]


def evaluate_scenario(
    row: dict[str, str],
    analyzer: Callable[[str], AnalysisResult] = analyze_qr_payload,
) -> ScenarioOutcome:
    """Run one scenario through the analyzer and check its expectations."""
    scenario_id = row["id"].strip()
    status = row["status"].strip()
    payload = row["payload"]
    min_level = row["min_level"].strip()
    max_level = row["max_level"].strip()
    must_fire = _parse_rule_list(row.get("must_fire", ""))
    must_not_fire = _parse_rule_list(row.get("must_not_fire", ""))

    if status not in {"expect", "known_gap"}:
        raise ValueError(f"Unknown scenario status {status!r} for {scenario_id}")
    if min_level not in LEVEL_ORDER or max_level not in LEVEL_ORDER:
        raise ValueError(
            f"Invalid level bounds [{min_level!r}, {max_level!r}] for {scenario_id}"
        )

    try:
        analysis = analyzer(payload)
    except Exception as exc:
        outcome_label = "FAIL" if status == "expect" else "GAP"
        return ScenarioOutcome(
            scenario_id=scenario_id,
            status=status,
            level="ERROR",
            score=None,
            fired_rules=[],
            result=outcome_label,
            reason=f"exception: {type(exc).__name__}: {exc}",
        )

    fired_rules: list[str] = []
    for finding in analysis.findings:
        if finding.points > 0 and finding.rule_id not in fired_rules:
            fired_rules.append(finding.rule_id)
    fired_set = set(fired_rules)

    reasons: list[str] = []
    actual_rank = LEVEL_ORDER.get(analysis.level)
    min_rank = LEVEL_ORDER[min_level]
    max_rank = LEVEL_ORDER[max_level]
    if actual_rank is None:
        reasons.append(f"unknown level {analysis.level}")
    elif actual_rank < min_rank:
        reasons.append(f"level {analysis.level} below min {min_level}")
    elif actual_rank > max_rank:
        reasons.append(f"level {analysis.level} above max {max_level}")

    for rule_id in must_fire:
        if rule_id not in fired_set:
            reasons.append(f"missing {rule_id}")

    for rule_id in must_not_fire:
        if rule_id in fired_set:
            reasons.append(f"unexpected {rule_id}")

    passed = len(reasons) == 0
    if status == "expect":
        outcome_label = "PASS" if passed else "FAIL"
    else:
        outcome_label = "GAP-CLOSED" if passed else "GAP"

    return ScenarioOutcome(
        scenario_id=scenario_id,
        status=status,
        level=analysis.level,
        score=analysis.score,
        fired_rules=fired_rules,
        result=outcome_label,
        reason="; ".join(reasons),
    )


def summarize_outcomes(outcomes: Iterable[ScenarioOutcome]) -> dict[str, int]:
    """Count scenario outcomes by result category."""
    totals = {"PASS": 0, "FAIL": 0, "GAP": 0, "GAP-CLOSED": 0}
    for outcome in outcomes:
        totals[outcome.result] = totals.get(outcome.result, 0) + 1
    return totals


def run_scenarios(
    scenarios: Iterable[dict[str, str]],
    analyzer: Callable[[str], AnalysisResult] = analyze_qr_payload,
) -> tuple[list[ScenarioOutcome], dict[str, int]]:
    """Evaluate all scenarios and return outcomes plus totals."""
    outcomes = [evaluate_scenario(row, analyzer=analyzer) for row in scenarios]
    totals = summarize_outcomes(outcomes)
    return outcomes, totals


def format_results(
    outcomes: list[ScenarioOutcome],
    totals: dict[str, int],
) -> str:
    """Format scenario outcomes and totals as a fixed-width text table."""
    headers = ("id", "status", "level", "score", "fired rules", "result", "reason")
    rows: list[tuple[str, str, str, str, str, str, str]] = []
    for item in outcomes:
        score_str = "-" if item.score is None else str(item.score)
        fired_str = ";".join(item.fired_rules) if item.fired_rules else "-"
        rows.append(
            (
                item.scenario_id,
                item.status,
                item.level,
                score_str,
                fired_str,
                item.result,
                item.reason,
            )
        )

    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            if len(cell) > widths[idx]:
                widths[idx] = len(cell)

    def _fmt_row(values: tuple[str, ...]) -> str:
        return " | ".join(val.ljust(widths[i]) for i, val in enumerate(values)).rstrip()

    separator = "-+-".join("-" * w for w in widths)
    lines = [_fmt_row(headers), separator]
    lines.extend(_fmt_row(row) for row in rows)
    lines.append("")
    lines.append(
        "Totals: "
        f"PASS={totals.get('PASS', 0)}  "
        f"FAIL={totals.get('FAIL', 0)}  "
        f"GAP={totals.get('GAP', 0)}  "
        f"GAP-CLOSED={totals.get('GAP-CLOSED', 0)}"
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the offline UPI/QR scenario runner."""
    parser = argparse.ArgumentParser(
        description="Run offline UPI/QR scenarios from eval/upi_scenarios.csv."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_SCENARIOS_PATH,
        help="Path to the scenarios CSV file.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_RESULTS_PATH,
        help="Path to write the formatted results table.",
    )
    args = parser.parse_args(argv)

    scenarios = load_scenarios(args.input)
    with offline_guard():
        outcomes, totals = run_scenarios(scenarios, analyzer=analyze_qr_payload)

    report = format_results(outcomes, totals)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report, encoding="utf-8")
    print(report, end="")

    return 1 if totals.get("FAIL", 0) > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
