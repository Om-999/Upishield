"""Evaluation script for UPIShield URL and APK analyzers."""

import argparse
from contextlib import nullcontext
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.apk_analyzer import analyze_apk
from engine.url_analyzer import analyze_url

DEFAULT_URL_CSV = PROJECT_ROOT / "eval" / "urls.csv"
DEFAULT_APK_DIR = PROJECT_ROOT / "eval" / "apks"
DEFAULT_THRESHOLD = 30


def compute_metrics(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    """Compute confusion matrix counts, precision, recall, F1, and accuracy."""
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have the same length.")

    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )
    total = len(y_true)
    accuracy = (tp + tn) / total if total > 0 else 0.0

    return {
        "total": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
    }


def _offline_context():
    """Patch network/WHOIS calls when running URL evaluation offline."""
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
    return (
        patch("engine.url_analyzer.httpx.Client", return_value=mock_client_cm),
        patch("engine.url_analyzer.whois.whois", return_value=old_domain),
    )


def evaluate_urls(
    csv_path: Path,
    threshold: int = DEFAULT_THRESHOLD,
    offline: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Evaluate analyze_url against a labeled CSV with columns (url, label)."""
    if not csv_path.is_file():
        raise FileNotFoundError(f"URL dataset not found: {csv_path}")

    y_true: list[int] = []
    y_pred: list[int] = []
    rows: list[dict[str, Any]] = []

    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        entries = list(reader)

    if offline:
        p1, p2 = _offline_context()
    else:
        p1, p2 = nullcontext(), nullcontext()

    with p1, p2:
        for row in entries:
            url = row["url"].strip()
            label = int(row["label"])
            result = analyze_url(url)
            pred = 1 if result.score >= threshold else 0

            y_true.append(label)
            y_pred.append(pred)
            rows.append(
                {
                    "target": url,
                    "label": label,
                    "pred": pred,
                    "score": result.score,
                    "level": result.level,
                }
            )

    metrics = compute_metrics(y_true, y_pred)
    y_pred_unverified_clean = [
        0 if row["level"] == "Unverified" else row["pred"] for row in rows
    ]
    unverified_count = sum(1 for row in rows if row["level"] == "Unverified")
    metrics["unverified_not_flagged"] = compute_metrics(y_true, y_pred_unverified_clean)
    metrics["unverified_count"] = unverified_count
    metrics["unverified_share"] = (unverified_count / len(rows)) if rows else 0.0
    return metrics, rows


def evaluate_apks(
    apk_dir: Path,
    threshold: int = DEFAULT_THRESHOLD,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Evaluate analyze_apk against a folder with benign/ and malicious/ APKs."""
    if not apk_dir.is_dir():
        raise FileNotFoundError(f"APK evaluation directory not found: {apk_dir}")

    labeled_files: list[tuple[Path, int]] = []
    for subdir_name, label in (("benign", 0), ("malicious", 1)):
        subdir = apk_dir / subdir_name
        if subdir.is_dir():
            for apk_file in sorted(subdir.glob("*.apk")):
                labeled_files.append((apk_file, label))

    y_true: list[int] = []
    y_pred: list[int] = []
    rows: list[dict[str, Any]] = []

    for apk_file, label in labeled_files:
        result = analyze_apk(apk_file)
        pred = 1 if result.score >= threshold else 0
        vt_finding = next(
            (f for f in result.findings if f.rule_id == "APK-12"), None
        )
        vt_status = "flagged" if vt_finding else "unavailable/clean"

        y_true.append(label)
        y_pred.append(pred)
        rows.append(
            {
                "target": apk_file.name,
                "label": label,
                "pred": pred,
                "score": result.score,
                "level": result.level,
                "vt": vt_status,
            }
        )

    metrics = compute_metrics(y_true, y_pred)
    y_pred_unverified_clean = [
        0 if row["level"] == "Unverified" else row["pred"] for row in rows
    ]
    unverified_count = sum(1 for row in rows if row["level"] == "Unverified")
    metrics["unverified_not_flagged"] = compute_metrics(y_true, y_pred_unverified_clean)
    metrics["unverified_count"] = unverified_count
    metrics["unverified_share"] = (unverified_count / len(rows)) if rows else 0.0
    return metrics, rows


def _print_confusion_and_scores(metrics: dict[str, Any]) -> None:
    print("Confusion Matrix:")
    print(f"  TP: {metrics['tp']:3d} | FP: {metrics['fp']:3d}")
    print(f"  FN: {metrics['fn']:3d} | TN: {metrics['tn']:3d}")
    print(f"Precision: {metrics['precision']:.3f}")
    print(f"Recall:    {metrics['recall']:.3f}")
    print(f"F1 Score:  {metrics['f1']:.3f}")
    print(f"Accuracy:  {metrics['accuracy']:.3f}")


def print_report(
    title: str,
    metrics: dict[str, Any],
    rows: list[dict[str, Any]] | None = None,
    include_vt: bool = False,
) -> None:
    """Print confusion matrix, precision/recall, and optional per-item table."""
    has_unverified_breakdown = "unverified_not_flagged" in metrics
    header_suffix = (
        " [default: Unverified counted as flagged]"
        if has_unverified_breakdown
        else ""
    )
    print(f"\n=== {title}{header_suffix} (n={metrics['total']}) ===")
    _print_confusion_and_scores(metrics)

    if has_unverified_breakdown:
        unverified_count = int(metrics.get("unverified_count", 0))
        unverified_share = float(metrics.get("unverified_share", 0.0))
        print(
            f"\nUnverified APKs: {unverified_count}/{metrics['total']} "
            f"({unverified_share:.1%})"
        )
        print(f"\n=== {title} [Unverified treated as NOT flagged] (n={metrics['total']}) ===")
        _print_confusion_and_scores(metrics["unverified_not_flagged"])

    if include_vt and rows:
        print("\nAPK vs VirusTotal Comparison:")
        print(f"{'APK':32s} {'True':>5s} {'Pred':>5s} {'Score':>6s} {'VirusTotal':>18s}")
        for row in rows:
            print(
                f"{row['target'][:32]:32s} "
                f"{row['label']:5d} {row['pred']:5d} {row['score']:6d} "
                f"{row.get('vt', 'N/A'):>18s}"
            )


def main() -> None:
    """Run UPIShield evaluation from CLI arguments."""
    parser = argparse.ArgumentParser(description="Evaluate UPIShield accuracy.")
    parser.add_argument("--urls", type=Path, default=DEFAULT_URL_CSV)
    parser.add_argument("--apk-dir", type=Path, default=DEFAULT_APK_DIR)
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD)
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Mock network/WHOIS checks during URL evaluation.",
    )
    args = parser.parse_args()

    if args.urls.is_file():
        url_metrics, url_rows = evaluate_urls(
            args.urls, threshold=args.threshold, offline=args.offline
        )
        print_report("URL Evaluation", url_metrics, url_rows)
    else:
        print(f"Skipping URL evaluation (not found: {args.urls})")

    if args.apk_dir.is_dir():
        apk_metrics, apk_rows = evaluate_apks(
            args.apk_dir, threshold=args.threshold
        )
        print_report("APK Evaluation", apk_metrics, apk_rows, include_vt=True)
    else:
        print(f"\nSkipping APK evaluation (directory not found: {args.apk_dir})")


if __name__ == "__main__":
    main()
