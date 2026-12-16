"""One-shot false-positive test runner for UPIShield APK analyzer."""

from __future__ import annotations

import argparse
from collections import Counter
import csv
import math
import os
from pathlib import Path
import re
import subprocess
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.apk_analyzer import analyze_apk, load_apk_brands_config

DEFAULT_SPLIT_CSV = PROJECT_ROOT / "eval" / "apk_benign_split.csv"
DEFAULT_TEST_DIR = PROJECT_ROOT / "samples" / "androzoo" / "test"
DEFAULT_PROTOCOL_MD = PROJECT_ROOT / "eval" / "apk_test_protocol.md"
DEFAULT_RESULTS_CSV = PROJECT_ROOT / "eval" / "results" / "apk_test_results.csv"
FLAGGED_THRESHOLD = 30


def read_protocol_commit(protocol_path: Path) -> str:
    """Extract the pre-registered engine commit hash from apk_test_protocol.md."""
    text = protocol_path.read_text(encoding="utf-8")
    match = re.search(r"Engine commit under test:\s*([0-9a-fA-F]{7,40})", text)
    if not match:
        raise ValueError(f"Could not find protocol commit in {protocol_path}")
    return match.group(1)


def check_engine_unchanged(protocol_commit: str) -> bool:
    """Return True if engine/ and data/brands.json match protocol_commit."""
    proc = subprocess.run(
        ["git", "diff", "--quiet", protocol_commit, "--", "engine", "data/brands.json"],
        cwd=PROJECT_ROOT,
        capture_output=True,
    )
    return proc.returncode == 0


def wilson_interval(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Compute a 95% Wilson score confidence interval for a proportion."""
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the one-shot APK false-positive test on split=test APKs."
    )
    parser.add_argument(
        "--split-csv",
        type=Path,
        default=DEFAULT_SPLIT_CSV,
        help="Path to apk_benign_split.csv.",
    )
    parser.add_argument(
        "--test-dir",
        type=Path,
        default=DEFAULT_TEST_DIR,
        help="Directory containing <sha256>.apk test files.",
    )
    parser.add_argument(
        "--protocol",
        type=Path,
        default=DEFAULT_PROTOCOL_MD,
        help="Path to apk_test_protocol.md.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_RESULTS_CSV,
        help="Output CSV path (refuses overwrite unless --force).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting existing results (labelled POST-HOC RERUN).",
    )
    args = parser.parse_args(argv)

    is_rerun = False
    if args.output.exists():
        if not args.force:
            print(
                f"Refusing to overwrite existing results file {args.output}. "
                "Use --force for a POST-HOC RERUN."
            )
            return 1
        is_rerun = True

    os.environ.pop("VT_API_KEY", None)
    load_apk_brands_config.cache_clear()

    protocol_commit = read_protocol_commit(args.protocol)
    engine_clean = check_engine_unchanged(protocol_commit)

    banners: list[str] = []
    if not engine_clean:
        banners.append("POST-HOC: engine changed since the pre-registered protocol")
    if is_rerun:
        banners.append("POST-HOC RERUN")

    with args.split_csv.open("r", encoding="utf-8", newline="") as handle:
        test_rows = [
            row
            for row in csv.DictReader(handle)
            if row.get("split", "").strip() == "test"
        ]

    allowed_shas = {row["sha256"].strip().lower() for row in test_rows}
    if args.test_dir.is_dir():
        extra_files = [
            p.name
            for p in sorted(args.test_dir.glob("*.apk"))
            if p.stem.lower() not in allowed_shas
        ]
        if extra_files:
            print(
                f"Refusing to run: found {len(extra_files)} APK(s) in {args.test_dir} "
                "not in split=test."
            )
            return 1

    analysed_rows: list[dict[str, object]] = []
    failed_rows: list[tuple[str, str, str]] = []
    level_counts: Counter[str] = Counter()
    rule_point_counts: Counter[str] = Counter()

    for row in test_rows:
        sha = row["sha256"].strip().lower()
        pkg = row.get("pkg_name", "").strip()
        apk_path = args.test_dir / f"{sha}.apk"
        if not apk_path.is_file():
            failed_rows.append((sha, pkg, "FileNotFoundError"))
            continue

        try:
            result = analyze_apk(apk_path)
        except Exception as exc:
            failed_rows.append((sha, pkg, type(exc).__name__))
            continue

        positive_rules = [f.rule_id for f in result.findings if f.points > 0]
        for rule_id in positive_rules:
            rule_point_counts[rule_id] += 1
        level_counts[result.level] += 1

        analysed_rows.append(
            {
                "sha256": sha,
                "pkg_name": result.details.get("package_name") or pkg,
                "score": result.score,
                "level": result.level,
                "flagged": int(result.score >= FLAGGED_THRESHOLD),
                "positive_rules": ";".join(positive_rules),
                "all_rules": ";".join(f.rule_id for f in result.findings),
                "cert_verification": result.details.get("cert_verification", ""),
                "protocol_status": " | ".join(banners) if banners else "pre-registered",
            }
        )

    analysed = len(analysed_rows)
    flagged_apps = [r for r in analysed_rows if r["flagged"] == 1]
    flagged_count = len(flagged_apps)
    fp_rate = (flagged_count / analysed) if analysed else 0.0
    ci_low, ci_high = wilson_interval(flagged_count, analysed)

    lines: list[str] = []
    for b in banners:
        lines.append(b)
    lines.append(f"Protocol engine commit: {protocol_commit}")
    lines.append(f"Test rows: {len(test_rows)} | Analysed: {analysed} | Failed: {len(failed_rows)}")
    if failed_rows:
        lines.append("Failures:")
        for sha, pkg, reason in failed_rows:
            lines.append(f"  {sha} ({pkg}): {reason}")
    lines.append(
        f"Flagged (score >= {FLAGGED_THRESHOLD}): {flagged_count}/{analysed} "
        f"({fp_rate:.2%}, 95% Wilson CI [{ci_low:.2%}, {ci_high:.2%}])"
    )
    lines.append("Level counts: " + ", ".join(f"{k}={v}" for k, v in sorted(level_counts.items())))
    lines.append(
        "Rules giving points (>0): "
        + (", ".join(f"{k}={v}" for k, v in sorted(rule_point_counts.items())) or "none")
    )
    lines.append("")
    lines.append("Flagged apps:")
    lines.append("package | score | level | rules")
    lines.append("--------+-------+-------+------")
    for r in flagged_apps:
        lines.append(
            f"{r['pkg_name']} | {r['score']} | {r['level']} | {r['positive_rules']}"
        )

    report_text = "\n".join(lines) + "\n"
    print(report_text, end="")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="") as handle:
        if banners:
            for b in banners:
                handle.write(f"# {b}\n")
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "sha256",
                "pkg_name",
                "score",
                "level",
                "flagged",
                "positive_rules",
                "all_rules",
                "cert_verification",
                "protocol_status",
            ],
        )
        writer.writeheader()
        writer.writerows(analysed_rows)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
