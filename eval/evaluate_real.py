"""Offline evaluation script for UPIShield on eval/data_real/dataset.csv.

Makes ZERO network calls (stubs redirect resolution and WHOIS, and blocks
socket.getaddrinfo and socket.create_connection). Evaluates static URL rules only.
"""

import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
import csv
from datetime import datetime, timezone
import ipaddress
import math
from pathlib import Path
import socket
import sys
from types import SimpleNamespace
from typing import Any, Iterator
from unittest.mock import patch
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.url_analyzer import analyze_url
from eval.build_dataset import registered_domain

DEFAULT_DATASET_PATH = PROJECT_ROOT / "eval" / "data_real" / "dataset.csv"
DEFAULT_TRANCO_PATH = PROJECT_ROOT / "eval" / "raw" / "tranco.csv"
DEFAULT_OUT_DIR = PROJECT_ROOT / "eval" / "data_real"

POPULAR_TRANCO_MAX_RANK = 100_000
SECONDARY_THRESHOLD = 60
TOP_FN_LIMIT = 20
SWEEP_THRESHOLDS: tuple[int, ...] = (5, 10, 15, 20, 25, 30, 35, 40, 50, 60)


def defang_hostname(url: str) -> str:
    """Return a defanged hostname (e.g. evil[.]example[.]com) without path/query."""
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").strip("[]").lower()
    if not host:
        return "[invalid-host]"
    scheme = parsed.scheme.lower()
    defanged_scheme = scheme.replace("http", "hxxp", 1) if scheme else "hxxp"
    return f"{defanged_scheme}://{host.replace('.', '[.]')}"


def rewrite_host_only(url: str) -> str:
    """Rewrite a URL to https://<hostname>/, dropping userinfo, port, path, query, fragment."""
    raw = url.strip()
    parsed = urlparse(raw)
    host = (parsed.hostname or "").strip("[]").lower()
    if not host:
        return raw
    if ":" in host:
        return f"https://[{host}]/"
    return f"https://{host}/"


def _is_ip_host(url: str) -> bool:
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").strip("[]")
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@contextmanager
def offline_guard() -> Iterator[None]:
    """Block all network/socket calls and stub URL redirect/WHOIS lookups."""

    def _blocked_socket(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("Network access is blocked in offline evaluation mode.")

    def _stub_redirects(
        url: str,
    ) -> tuple[str | None, list[str], str | None, str | None]:
        return None, [url], "Offline mode: redirect resolution skipped.", None

    unavailable_whois = SimpleNamespace(creation_date=None)

    with (
        patch("socket.getaddrinfo", side_effect=_blocked_socket),
        patch("socket.create_connection", side_effect=_blocked_socket),
        patch("engine.url_analyzer.resolve_url_redirects", side_effect=_stub_redirects),
        patch("engine.url_analyzer.whois.whois", return_value=unavailable_whois),
    ):
        yield


def wilson_interval(
    k: int, n: int, z: float = 1.96
) -> tuple[float, float] | None:
    """Return 95% Wilson score confidence interval (low, high) in [0, 1], or None if n == 0."""
    if n <= 0:
        return None
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def _format_rate_ci(
    label: str,
    k: int,
    n: int,
    decimals: int,
    scale: float = 1.0,
) -> str:
    """Format a rate with its k/n counts and 95% Wilson interval."""
    ci = wilson_interval(k, n)
    if ci is None:
        return f"{label}=n/a ({k}/{n}, 95% CI n/a)"
    val = (k / n) * scale
    lo = ci[0] * scale
    hi = ci[1] * scale
    return (
        f"{label}={val:.{decimals}f} "
        f"({k}/{n}, 95% CI {lo:.{decimals}f}-{hi:.{decimals}f})"
    )


def compute_detailed_metrics(
    y_true: list[int], y_pred: list[int]
) -> dict[str, Any]:
    """Compute confusion matrix, precision, recall, F1, accuracy, FPR, and FP/1000."""
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have the same length.")

    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    total = len(y_true)
    negatives = fp + tn
    positives = tp + fn

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / positives if positives > 0 else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )
    accuracy = (tp + tn) / total if total > 0 else 0.0
    fpr = fp / negatives if negatives > 0 else 0.0
    fp_per_1000 = fpr * 1000.0

    return {
        "total": total,
        "positives": positives,
        "negatives": negatives,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
        "fpr": fpr,
        "fp_per_1000": fp_per_1000,
    }


def _load_top_100k_domains(tranco_path: Path) -> set[str] | None:
    """Load registered domains ranked <= 100,000 from tranco.csv, or None if missing."""
    if not tranco_path.is_file():
        return None
    domains: set[str] = set()
    with tranco_path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split(",", 1)
            if len(parts) != 2:
                continue
            try:
                rank = int(parts[0].strip())
            except ValueError:
                continue
            if 1 <= rank <= POPULAR_TRANCO_MAX_RANK:
                dom = registered_domain(f"https://{parts[1].strip()}/")
                if dom:
                    domains.add(dom)
    return domains


def compute_headline_recall_breakdown(
    evaluated_rows: list[dict[str, Any]],
    top_100k_domains: set[str] | None,
    threshold: int,
) -> dict[str, dict[str, Any]]:
    """Break down headline phishing recall into raw_ip, on_popular_domain, dedicated_domain."""
    groups: dict[str, list[dict[str, Any]]] = {
        "raw_ip": [],
        "on_popular_domain": [],
        "dedicated_domain": [],
    }

    for row in evaluated_rows:
        if row["slice"] != "random" or row["label"] != "phishing":
            continue
        if _is_ip_host(row["url"]):
            groups["raw_ip"].append(row)
        elif top_100k_domains is not None and (
            registered_domain(row["url"]) in top_100k_domains
        ):
            groups["on_popular_domain"].append(row)
        else:
            groups["dedicated_domain"].append(row)

    breakdown: dict[str, dict[str, Any]] = {}
    for name, items in groups.items():
        if name == "on_popular_domain" and top_100k_domains is None:
            continue
        total = len(items)
        tp = sum(1 for item in items if item["score"] >= threshold)
        breakdown[name] = {
            "total": total,
            "tp": tp,
            "recall": (tp / total) if total > 0 else 0.0,
        }
    return breakdown


def collapse_unique_hosts(
    rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Collapse evaluated rows to one entry per unique analyzed hostname."""
    by_host: dict[str, dict[str, Any]] = {}
    for row in rows:
        host = (urlparse(row.get("target_url") or row["url"]).hostname or "").lower()
        if not host:
            continue
        existing = by_host.get(host)
        if existing is None or row["score"] > existing["score"]:
            by_host[host] = {
                "host": host,
                "label": row["label"],
                "score": row["score"],
            }
    return list(by_host.values())


def compute_threshold_sweep(
    headline_rows: list[dict[str, Any]],
    thresholds: tuple[int, ...] = SWEEP_THRESHOLDS,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, dict[str, Any] | None]:
    """Compute metrics across thresholds and select dev-only best F1 / FPR<=0.01."""
    y_true = [1 if r["label"] == "phishing" else 0 for r in headline_rows]
    table: list[dict[str, Any]] = []
    for thresh in thresholds:
        y_pred = [1 if r["score"] >= thresh else 0 for r in headline_rows]
        m = compute_detailed_metrics(y_true, y_pred)
        m["threshold"] = thresh
        table.append(m)

    best_f1 = max(table, key=lambda r: (r["f1"], -r["threshold"])) if table else None
    fpr_candidates = [r for r in table if r["fpr"] <= 0.01]
    best_recall_low_fpr = (
        max(fpr_candidates, key=lambda r: (r["recall"], -r["threshold"]))
        if fpr_candidates
        else None
    )
    return table, best_f1, best_recall_low_fpr


def _format_report(
    split: str,
    view: str,
    rewritten_count: int,
    evaluated_rows: list[dict[str, Any]],
    threshold: int,
    top_100k_domains: set[str] | None,
    sweep: bool = False,
) -> str:
    """Format console evaluation report without ever printing full phishing URLs."""
    lines: list[str] = [
        f"=== UPIShield Offline Real-Data Evaluation (split={split}, view={view}, n={len(evaluated_rows)}) ===",
        "Note: Offline mode evaluates static URL rules only (URL-09 WHOIS and redirect rules are disabled).",
        f"Rewritten URLs (differing from original): {rewritten_count}",
    ]

    # Per-(label, slice) row and unique-host counts in the active view
    group_rows: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in evaluated_rows:
        group_rows[(row["label"], row["slice"])].append(row)
    lines.append("Counts by (label, slice):")
    for (label, slice_name), items in sorted(group_rows.items()):
        unique_hosts = {
            (urlparse(item.get("target_url") or item["url"]).hostname or "").lower()
            for item in items
        }
        lines.append(
            f"  {label:8s} | {slice_name:14s}: rows={len(items):4d}, unique_hosts={len(unique_hosts):4d}"
        )

    random_rows = [r for r in evaluated_rows if r["slice"] == "random"]
    unique_random_rows = collapse_unique_hosts(random_rows)

    for thresh in (threshold, SECONDARY_THRESHOLD):
        lines.append("")
        lines.append(f"--- Threshold >= {thresh} ---")
        m_rand = compute_detailed_metrics(
            [1 if r["label"] == "phishing" else 0 for r in random_rows],
            [1 if r["score"] >= thresh else 0 for r in random_rows],
        )
        lines.append(
            f"[HEADLINE slice=random] (n={m_rand['total']}, phish={m_rand['positives']}, benign={m_rand['negatives']})"
        )
        lines.append(
            f"  TP={m_rand['tp']} FP={m_rand['fp']} FN={m_rand['fn']} TN={m_rand['tn']} | "
            f"Precision={m_rand['precision']:.3f} "
            f"{_format_rate_ci('Recall', m_rand['tp'], m_rand['positives'], 3)} "
            f"F1={m_rand['f1']:.3f} Accuracy={m_rand['accuracy']:.3f} "
            f"{_format_rate_ci('FPR', m_rand['fp'], m_rand['negatives'], 4)} "
            f"{_format_rate_ci('FP/1000', m_rand['fp'], m_rand['negatives'], 2, scale=1000.0)}"
        )

        m_uniq = compute_detailed_metrics(
            [1 if r["label"] == "phishing" else 0 for r in unique_random_rows],
            [1 if r["score"] >= thresh else 0 for r in unique_random_rows],
        )
        lines.append(
            f"[UNIQUE-HOST HEADLINE slice=random] (hosts={m_uniq['total']}, phish={m_uniq['positives']}, benign={m_uniq['negatives']})"
        )
        lines.append(
            f"  TP={m_uniq['tp']} FP={m_uniq['fp']} FN={m_uniq['fn']} TN={m_uniq['tn']} | "
            f"Precision={m_uniq['precision']:.3f} "
            f"{_format_rate_ci('Recall', m_uniq['tp'], m_uniq['positives'], 3)} "
            f"F1={m_uniq['f1']:.3f} Accuracy={m_uniq['accuracy']:.3f} "
            f"{_format_rate_ci('FPR', m_uniq['fp'], m_uniq['negatives'], 4)} "
            f"{_format_rate_ci('FP/1000', m_uniq['fp'], m_uniq['negatives'], 2, scale=1000.0)}"
        )

        kw_rows = [r for r in evaluated_rows if r["slice"] == "india_keyword"]
        if kw_rows:
            m_kw = compute_detailed_metrics(
                [1 if r["label"] == "phishing" else 0 for r in kw_rows],
                [1 if r["score"] >= thresh else 0 for r in kw_rows],
            )
            lines.append(
                f"[slice=india_keyword] (n={m_kw['total']}, phish={m_kw['positives']}) "
                f"TP={m_kw['tp']} FN={m_kw['fn']} "
                f"{_format_rate_ci('Recall', m_kw['tp'], m_kw['positives'], 3)}"
            )

        hm_rows = [r for r in evaluated_rows if r["slice"] == "india_handmade"]
        if hm_rows:
            m_hm = compute_detailed_metrics(
                [1 if r["label"] == "phishing" else 0 for r in hm_rows],
                [1 if r["score"] >= thresh else 0 for r in hm_rows],
            )
            lines.append(
                f"[slice=india_handmade] (n={m_hm['total']}, benign={m_hm['negatives']}) "
                f"FP={m_hm['fp']} TN={m_hm['tn']} "
                f"{_format_rate_ci('FPR', m_hm['fp'], m_hm['negatives'], 4)} "
                f"{_format_rate_ci('FP/1000', m_hm['fp'], m_hm['negatives'], 2, scale=1000.0)}"
            )

    if sweep:
        table, best_f1, best_low_fpr = compute_threshold_sweep(random_rows)
        lines.append("")
        lines.append("--- Threshold Sweep (HEADLINE slice=random, dev only) ---")
        lines.append(
            f"  {'Thresh':>6s} {'n':>5s} {'TP':>5s} {'FP':>5s} {'FN':>5s} {'TN':>5s} "
            f"{'Prec':>7s} {'Rec':>7s} {'FPR':>8s} {'FP/1000':>8s} | "
            f"{'Recall 95% CI':28s} | {'FPR 95% CI':30s} | {'FP/1000 95% CI'}"
        )
        for row_m in table:
            rec_str = _format_rate_ci("Rec", row_m["tp"], row_m["positives"], 3)
            fpr_str = _format_rate_ci("FPR", row_m["fp"], row_m["negatives"], 4)
            fpk_str = _format_rate_ci(
                "FP/1000", row_m["fp"], row_m["negatives"], 2, scale=1000.0
            )
            lines.append(
                f"  {row_m['threshold']:6d} {row_m['total']:5d} {row_m['tp']:5d} {row_m['fp']:5d} "
                f"{row_m['fn']:5d} {row_m['tn']:5d} {row_m['precision']:7.3f} "
                f"{row_m['recall']:7.3f} {row_m['fpr']:8.4f} {row_m['fp_per_1000']:8.2f} | "
                f"{rec_str:28s} | {fpr_str:30s} | {fpk_str}"
            )
        if best_f1 is not None:
            lines.append(
                f"  Best by F1 (dev only, not a final result): threshold={best_f1['threshold']} "
                f"(F1={best_f1['f1']:.3f}, P={best_f1['precision']:.3f}, R={best_f1['recall']:.3f})"
            )
        if best_low_fpr is not None:
            lines.append(
                f"  Largest recall with FPR<=0.01 (dev only, not a final result): "
                f"threshold={best_low_fpr['threshold']} "
                f"(R={best_low_fpr['recall']:.3f}, FPR={best_low_fpr['fpr']:.4f})"
            )
        else:
            lines.append(
                "  Largest recall with FPR<=0.01 (dev only, not a final result): None"
            )

    # Three-way recall breakdown at primary threshold
    lines.append("")
    lines.append(f"--- Headline Phishing Recall Breakdown (threshold >= {threshold}) ---")
    if top_100k_domains is None:
        lines.append("Note: tranco.csv not found; skipping on_popular_domain split.")
    breakdown = compute_headline_recall_breakdown(
        evaluated_rows, top_100k_domains, threshold
    )
    for group_name, stats in breakdown.items():
        rec_ci = _format_rate_ci("Recall", stats["tp"], stats["total"], 3)
        lines.append(
            f"  {group_name:18s}: TP={stats['tp']:3d} / {stats['total']:3d} ({rec_ci})"
        )

    # Per-rule table
    lines.append("")
    lines.append("--- Per-Rule Firing Table ---")
    rule_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"phish_n": 0, "benign_n": 0, "phish_pts": 0, "benign_pts": 0}
    )
    for row in evaluated_rows:
        is_phish = row["label"] == "phishing"
        for rid, pts in row["rule_points"].items():
            if is_phish:
                rule_stats[rid]["phish_n"] += 1
                rule_stats[rid]["phish_pts"] += pts
            else:
                rule_stats[rid]["benign_n"] += 1
                rule_stats[rid]["benign_pts"] += pts

    lines.append(
        f"  {'Rule':10s} {'PhishN':>7s} {'PhishPts':>9s} {'BenignN':>8s} {'BenignPts':>10s}"
    )
    for rid in sorted(rule_stats):
        st = rule_stats[rid]
        lines.append(
            f"  {rid:10s} {st['phish_n']:7d} {st['phish_pts']:9d} "
            f"{st['benign_n']:8d} {st['benign_pts']:10d}"
        )

    # Top 20 false negatives (defanged hostname only!)
    false_negatives = [
        r
        for r in evaluated_rows
        if r["label"] == "phishing" and r["score"] < threshold
    ]
    false_negatives.sort(key=lambda r: (r["score"], r["slice"]))
    lines.append("")
    lines.append(
        f"--- Top {TOP_FN_LIMIT} False Negatives (showing {min(TOP_FN_LIMIT, len(false_negatives))} of {len(false_negatives)}) ---"
    )
    for item in false_negatives[:TOP_FN_LIMIT]:
        lines.append(
            f"  score={item['score']:3d} slice={item['slice']} host={defang_hostname(item['url'])} rules={item['rule_ids']}"
        )

    # Top 20 hostnames of false positives (benign plain hostname)
    false_positives = [
        r
        for r in evaluated_rows
        if r["label"] == "benign" and r["score"] >= threshold
    ]
    fp_host_counts = Counter(
        (urlparse(item["url"]).hostname or "").lower() for item in false_positives
    )
    lines.append("")
    lines.append(
        f"--- Top {TOP_FN_LIMIT} False Positive Hostnames (total FP rows={len(false_positives)}, unique hosts={len(fp_host_counts)}) ---"
    )
    for host, count in fp_host_counts.most_common(TOP_FN_LIMIT):
        lines.append(f"  count={count:3d} host={host}")

    if split == "dev":
        benign_fired: dict[str, tuple[int, str]] = {}
        for item in evaluated_rows:
            if item["label"] != "benign":
                continue
            scoring_rules = [
                rid for rid, pts in item["rule_points"].items() if pts > 0
            ]
            if not scoring_rules:
                continue
            host = (
                urlparse(item.get("target_url") or item["url"]).hostname or ""
            ).lower()
            if not host:
                continue
            existing = benign_fired.get(host)
            if existing is None or item["score"] > existing[0]:
                benign_fired[host] = (item["score"], ";".join(scoring_rules))

        lines.append("")
        lines.append(
            f"--- Benign hosts where any scoring rule fired (n={len(benign_fired)}) ---"
        )
        for host in sorted(benign_fired):
            sc, rids = benign_fired[host]
            lines.append(f"  score={sc:3d} host={host} rules={rids}")

    return "\n".join(lines) + "\n"


def evaluate_real(
    split: str,
    threshold: int = 30,
    limit: int | None = None,
    final: bool = False,
    force: bool = False,
    view: str = "full",
    sweep: bool = False,
    dataset_path: Path = DEFAULT_DATASET_PATH,
    tranco_path: Path = DEFAULT_TRANCO_PATH,
    out_dir: Path = DEFAULT_OUT_DIR,
) -> dict[str, Any]:
    """Run offline evaluation on a single split of dataset.csv."""
    if split not in {"dev", "test"}:
        raise ValueError(f"Invalid split: {split}")
    if view not in {"full", "host"}:
        raise ValueError(f"Invalid view: {view}")
    if sweep and split != "dev":
        raise ValueError(
            "--sweep is only allowed with --split dev (thresholds must never be tuned on the test split)."
        )

    marker_path = out_dir / "TEST_RUN_DONE.txt"
    warning_message: str | None = None
    if split == "test":
        if not final:
            raise ValueError("Running --split test requires the --final flag.")
        if marker_path.exists() and not force:
            raise RuntimeError(
                f"Test evaluation already ran ({marker_path}). "
                "Refusing to re-run without --force."
            )
        if marker_path.exists() and force:
            warning_message = (
                "WARNING: --force used on --split test after TEST_RUN_DONE.txt exists. "
                "These test metrics are invalid for final reporting."
            )
            print(warning_message, file=sys.stderr)

    if not dataset_path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")

    with dataset_path.open("r", encoding="utf-8", newline="") as handle:
        split_rows = [
            row for row in csv.DictReader(handle) if row.get("split") == split
        ]

    if limit is not None:
        split_rows = split_rows[:limit]

    top_100k_domains = _load_top_100k_domains(tranco_path)

    evaluated_rows: list[dict[str, Any]] = []
    rewritten_count = 0
    with offline_guard():
        for row in split_rows:
            orig_url = row["url"]
            target_url = rewrite_host_only(orig_url) if view == "host" else orig_url
            if view == "host" and target_url != orig_url:
                rewritten_count += 1
            result = analyze_url(target_url)
            rule_points = {f.rule_id: f.points for f in result.findings}
            rule_ids_str = ";".join(f.rule_id for f in result.findings)
            predicted = "phishing" if result.score >= threshold else "benign"
            evaluated_rows.append(
                {
                    "url": orig_url,
                    "target_url": target_url,
                    "label": row["label"],
                    "slice": row["slice"],
                    "source": row["source"],
                    "score": result.score,
                    "level": result.level,
                    "rule_ids": rule_ids_str,
                    "predicted": predicted,
                    "rule_points": rule_points,
                }
            )

    out_dir.mkdir(parents=True, exist_ok=True)
    results_csv = out_dir / f"results_{split}_{view}.csv"
    with results_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "url",
                "label",
                "slice",
                "source",
                "score",
                "level",
                "rule_ids",
                "predicted",
            ],
        )
        writer.writeheader()
        for item in evaluated_rows:
            writer.writerow(
                {k: item[k] for k in writer.fieldnames}  # type: ignore[arg-type]
            )

    if split == "test":
        marker_path.write_text(
            f"completed_at_utc={datetime.now(timezone.utc).isoformat()}\n",
            encoding="utf-8",
        )

    report_text = _format_report(
        split,
        view,
        rewritten_count,
        evaluated_rows,
        threshold,
        top_100k_domains,
        sweep=sweep,
    )
    return {
        "report_text": report_text,
        "results_csv": results_csv,
        "marker_path": marker_path,
        "warning_message": warning_message,
        "evaluated_count": len(evaluated_rows),
        "rewritten_count": rewritten_count,
    }


def main(argv: list[str] | None = None) -> None:
    """CLI entry point for offline real-data evaluation."""
    parser = argparse.ArgumentParser(
        description="Evaluate UPIShield offline on eval/data_real/dataset.csv."
    )
    parser.add_argument("--split", choices=["dev", "test"], required=True)
    parser.add_argument("--view", choices=["full", "host"], default="full")
    parser.add_argument("--threshold", type=int, default=30)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--final", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--sweep", action="store_true")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--tranco", type=Path, default=DEFAULT_TRANCO_PATH)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args(argv)

    try:
        res = evaluate_real(
            split=args.split,
            threshold=args.threshold,
            limit=args.limit,
            final=args.final,
            force=args.force,
            view=args.view,
            sweep=args.sweep,
            dataset_path=args.dataset,
            tranco_path=args.tranco,
            out_dir=args.out_dir,
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    print(res["report_text"], end="")


if __name__ == "__main__":
    main()
