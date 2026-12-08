"""Build a reproducible real-data evaluation dataset from local raw feeds.

Reads local files only; never fetches, opens, or visits any URL.
"""

import argparse
from collections import Counter
import csv
from pathlib import Path
import random
from typing import Any
from urllib.parse import urlparse, urlunparse

import tldextract

SEED = 42
MAX_URL_LENGTH = 2000
MAX_PER_HOSTNAME = 2
MAX_PER_DOMAIN = 5
PHISH_INDIA_PER_SPLIT = 60
PHISH_RANDOM_PER_SPLIT = 150
BENIGN_PER_BUCKET = 100

TRANCO_BUCKETS: tuple[tuple[str, int, int], ...] = (
    ("tranco_top1k", 1, 1000),
    ("tranco_1k_10k", 1001, 10000),
    ("tranco_10k_100k", 10001, 100000),
    ("tranco_100k_1m", 100001, 1000000),
)

INDIA_KEYWORDS: tuple[str, ...] = (
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "kotak",
    "paytm",
    "phonepe",
    "gpay",
    "upi",
    "bhim",
    "npci",
    "irctc",
    "kyc",
    "aadhaar",
    "uidai",
)

DEFAULT_RAW_DIR = Path(__file__).resolve().parent / "raw"
DEFAULT_OUT_DIR = Path(__file__).resolve().parent / "data_real"

_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    extra_suffixes=["bank.in"],
)


def _canonical_url(url: str) -> str:
    """Return URL with scheme and netloc lowercased for exact deduplication."""
    parsed = urlparse(url)
    return urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            parsed.path,
            parsed.params,
            parsed.query,
            parsed.fragment,
        )
    )


def _extract_domain_parts(hostname: str) -> str:
    """Return the registered domain for a hostname using offline tldextract."""
    host = hostname.strip("[]").lower()
    if not host:
        return ""
    ext = _TLD_EXTRACTOR(host)
    return (ext.top_domain_under_public_suffix or host).lower()


def _assign_domains_to_splits(
    domains: set[str], rng: random.Random
) -> dict[str, str]:
    """Assign each registered domain as a whole to dev or test (50/50)."""
    ordered = sorted(domains)
    rng.shuffle(ordered)
    return {
        domain: ("dev" if idx % 2 == 0 else "test")
        for idx, domain in enumerate(ordered)
    }


def _has_india_keyword(hostname: str, path: str) -> bool:
    """Return True if any India keyword appears in hostname or path."""
    haystack = f"{hostname} {path}".lower()
    return any(kw in haystack for kw in INDIA_KEYWORDS)


def _load_phishing_urls(
    raw_dir: Path, skipped: Counter[str]
) -> tuple[list[dict[str, str]], set[str]]:
    """Read, validate, and deduplicate phishing URLs from openphish_* and phishdb_*."""
    phish_files = sorted(raw_dir.glob("openphish_*.txt")) + sorted(
        raw_dir.glob("phishdb_*.txt")
    )
    seen_canonical: set[str] = set()
    entries: list[dict[str, str]] = []
    phish_domains: set[str] = set()

    for file_path in phish_files:
        source_name = file_path.stem
        with file_path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    skipped["phish_blank"] += 1
                    continue
                lowered = line.lower()
                if not lowered.startswith(("http://", "https://")):
                    skipped["phish_bad_scheme"] += 1
                    continue
                if len(line) > MAX_URL_LENGTH:
                    skipped["phish_too_long"] += 1
                    continue

                parsed = urlparse(line)
                hostname = (parsed.hostname or "").lower()
                if not hostname:
                    skipped["phish_missing_host"] += 1
                    continue

                canon = _canonical_url(line)
                if canon in seen_canonical:
                    skipped["phish_duplicate"] += 1
                    continue
                seen_canonical.add(canon)

                reg_domain = _extract_domain_parts(hostname)
                phish_domains.add(reg_domain)
                entries.append(
                    {
                        "url": line,
                        "hostname": hostname,
                        "path": parsed.path or "",
                        "reg_domain": reg_domain,
                        "source": source_name,
                    }
                )

    return entries, phish_domains


def _sample_phishing_rows(
    entries: list[dict[str, str]],
    rng: random.Random,
) -> tuple[list[dict[str, str]], dict[str, int]]:
    """Split phishing URLs by registered domain, cap per host/domain, and sample slices."""
    domain_to_split = _assign_domains_to_splits(
        {e["reg_domain"] for e in entries}, rng
    )
    by_split: dict[str, list[dict[str, str]]] = {"dev": [], "test": []}
    for entry in entries:
        by_split[domain_to_split[entry["reg_domain"]]].append(entry)

    rows: list[dict[str, str]] = []
    shortfalls: dict[str, int] = {}

    for split_name in ("dev", "test"):
        pool = list(by_split[split_name])
        pool.sort(key=lambda item: (item["url"], item["source"]))
        rng.shuffle(pool)

        india_candidates = [
            e for e in pool if _has_india_keyword(e["hostname"], e["path"])
        ]
        random_candidates = [
            e for e in pool if not _has_india_keyword(e["hostname"], e["path"])
        ]

        host_counts: Counter[str] = Counter()
        domain_counts: Counter[str] = Counter()

        def _take_with_caps(
            candidates: list[dict[str, str]], limit: int, slice_name: str
        ) -> int:
            taken = 0
            for item in candidates:
                if taken >= limit:
                    break
                if host_counts[item["hostname"]] >= MAX_PER_HOSTNAME:
                    continue
                if domain_counts[item["reg_domain"]] >= MAX_PER_DOMAIN:
                    continue
                host_counts[item["hostname"]] += 1
                domain_counts[item["reg_domain"]] += 1
                rows.append(
                    {
                        "url": item["url"],
                        "label": "phishing",
                        "split": split_name,
                        "source": item["source"],
                        "slice": slice_name,
                        "note": "",
                    }
                )
                taken += 1
            return taken

        india_taken = _take_with_caps(
            india_candidates, PHISH_INDIA_PER_SPLIT, "india_keyword"
        )
        random_taken = _take_with_caps(
            random_candidates, PHISH_RANDOM_PER_SPLIT, "random"
        )

        if india_taken < PHISH_INDIA_PER_SPLIT:
            shortfalls[f"{split_name}_phishing_india_keyword"] = (
                PHISH_INDIA_PER_SPLIT - india_taken
            )
        if random_taken < PHISH_RANDOM_PER_SPLIT:
            shortfalls[f"{split_name}_phishing_random"] = (
                PHISH_RANDOM_PER_SPLIT - random_taken
            )

    return rows, shortfalls


def _load_and_sample_tranco(
    raw_dir: Path,
    phish_domains: set[str],
    rng: random.Random,
    skipped: Counter[str],
) -> tuple[list[dict[str, str]], dict[str, int]]:
    """Sample stratified benign domains from tranco.csv without phishing conflicts."""
    tranco_path = raw_dir / "tranco.csv"
    if not tranco_path.is_file():
        return [], {
            bucket_name: BENIGN_PER_BUCKET for bucket_name, _, _ in TRANCO_BUCKETS
        }

    bucket_pools: dict[str, list[tuple[str, str]]] = {
        bucket_name: [] for bucket_name, _, _ in TRANCO_BUCKETS
    }
    seen_reg_domains: set[str] = set()

    with tranco_path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                skipped["tranco_blank"] += 1
                continue
            parts = line.split(",", 1)
            if len(parts) != 2:
                skipped["tranco_malformed"] += 1
                continue
            try:
                rank = int(parts[0].strip())
            except ValueError:
                skipped["tranco_bad_rank"] += 1
                continue

            domain = parts[1].strip().lower()
            if not domain:
                skipped["tranco_empty_domain"] += 1
                continue

            reg_domain = _extract_domain_parts(domain)
            if reg_domain in phish_domains:
                skipped["tranco_phishing_conflict"] += 1
                continue
            if reg_domain in seen_reg_domains:
                skipped["tranco_duplicate_domain"] += 1
                continue

            for bucket_name, low, high in TRANCO_BUCKETS:
                if low <= rank <= high:
                    seen_reg_domains.add(reg_domain)
                    bucket_pools[bucket_name].append((domain, reg_domain))
                    break

    sampled_items: list[tuple[str, str, str]] = []
    shortfalls: dict[str, int] = {}

    for bucket_name, _, _ in TRANCO_BUCKETS:
        pool = sorted(bucket_pools[bucket_name])
        rng.shuffle(pool)
        chosen = pool[:BENIGN_PER_BUCKET]
        if len(chosen) < BENIGN_PER_BUCKET:
            shortfalls[f"benign_{bucket_name}"] = BENIGN_PER_BUCKET - len(chosen)
        for domain, reg_domain in chosen:
            sampled_items.append((bucket_name, domain, reg_domain))

    domain_to_split = _assign_domains_to_splits(
        {reg_domain for _, _, reg_domain in sampled_items}, rng
    )

    rows: list[dict[str, str]] = []
    for bucket_name, domain, reg_domain in sampled_items:
        split_name = domain_to_split[reg_domain]
        rows.append(
            {
                "url": f"https://{domain}/",
                "label": "benign",
                "split": split_name,
                "source": bucket_name,
                "slice": "random",
                "note": "homepage",
            }
        )
        rows.append(
            {
                "url": f"https://{domain}/login",
                "label": "benign",
                "split": split_name,
                "source": bucket_name,
                "slice": "random",
                "note": "synthetic_login_path",
            }
        )

    return rows, shortfalls


def _load_india_benign(
    raw_dir: Path,
    phish_domains: set[str],
    rng: random.Random,
    skipped: Counter[str],
) -> list[dict[str, str]]:
    """Read optional india_benign.txt and split 50/50 by registered domain."""
    india_path = raw_dir / "india_benign.txt"
    if not india_path.is_file():
        return []

    seen_canonical: set[str] = set()
    entries: list[tuple[str, str]] = []

    with india_path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                skipped["india_benign_blank"] += 1
                continue
            if not line.lower().startswith(("http://", "https://")):
                skipped["india_benign_bad_scheme"] += 1
                continue
            if len(line) > MAX_URL_LENGTH:
                skipped["india_benign_too_long"] += 1
                continue

            parsed = urlparse(line)
            hostname = (parsed.hostname or "").lower()
            if not hostname:
                skipped["india_benign_missing_host"] += 1
                continue

            canon = _canonical_url(line)
            if canon in seen_canonical:
                skipped["india_benign_duplicate"] += 1
                continue
            seen_canonical.add(canon)

            reg_domain = _extract_domain_parts(hostname)
            if reg_domain in phish_domains:
                skipped["india_benign_phishing_conflict"] += 1
                continue

            entries.append((line, reg_domain))

    domain_to_split = _assign_domains_to_splits(
        {reg_domain for _, reg_domain in entries}, rng
    )
    return [
        {
            "url": url,
            "label": "benign",
            "split": domain_to_split[reg_domain],
            "source": "india_benign",
            "slice": "india_handmade",
            "note": "",
        }
        for url, reg_domain in entries
    ]


def _format_summary(
    rows: list[dict[str, str]],
    skipped: Counter[str],
    shortfalls: dict[str, int],
) -> str:
    """Format dataset counts, dropped/duplicate stats, and target shortfalls."""
    lines: list[str] = [f"Total rows: {len(rows)}", ""]

    by_group: Counter[tuple[str, str, str, str]] = Counter()
    for row in rows:
        by_group[(row["split"], row["label"], row["slice"], row["source"])] += 1

    lines.append("Counts by (split, label, slice, source):")
    for (split_name, label, slice_name, source), count in sorted(by_group.items()):
        lines.append(
            f"  {split_name:4s} | {label:8s} | {slice_name:14s} | {source:24s} : {count}"
        )

    dups = skipped.get("phish_duplicate", 0) + skipped.get("india_benign_duplicate", 0)
    lines.append("")
    lines.append(f"Duplicates removed: {dups}")
    lines.append("Skipped lines by reason:")
    if not skipped:
        lines.append("  (none)")
    else:
        for reason, count in sorted(skipped.items()):
            lines.append(f"  {reason}: {count}")

    lines.append("")
    lines.append("Target shortfalls:")
    if not shortfalls:
        lines.append("  (none)")
    else:
        for key, missing in sorted(shortfalls.items()):
            lines.append(f"  {key}: short by {missing}")

    return "\n".join(lines) + "\n"


def build_dataset(
    raw_dir: Path = DEFAULT_RAW_DIR,
    out_dir: Path = DEFAULT_OUT_DIR,
    seed: int = SEED,
) -> dict[str, Any]:
    """Build dataset.csv and summary.txt from local raw files."""
    rng = random.Random(seed)
    skipped: Counter[str] = Counter()

    phish_entries, phish_domains = _load_phishing_urls(raw_dir, skipped)
    phish_rows, phish_shortfalls = _sample_phishing_rows(phish_entries, rng)
    tranco_rows, tranco_shortfalls = _load_and_sample_tranco(
        raw_dir, phish_domains, rng, skipped
    )
    india_benign_rows = _load_india_benign(raw_dir, phish_domains, rng, skipped)

    all_rows = phish_rows + tranco_rows + india_benign_rows
    all_shortfalls = {**phish_shortfalls, **tranco_shortfalls}

    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "dataset.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["url", "label", "split", "source", "slice", "note"],
        )
        writer.writeheader()
        writer.writerows(all_rows)

    summary_text = _format_summary(all_rows, skipped, all_shortfalls)
    summary_path = out_dir / "summary.txt"
    summary_path.write_text(summary_text, encoding="utf-8")

    return {
        "csv_path": csv_path,
        "summary_path": summary_path,
        "summary_text": summary_text,
        "total_rows": len(all_rows),
        "skipped": dict(skipped),
        "shortfalls": all_shortfalls,
    }


def main() -> None:
    """CLI entry point for building the real-data evaluation dataset."""
    parser = argparse.ArgumentParser(
        description="Build reproducible dev/test dataset from local raw feeds."
    )
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()

    result = build_dataset(
        raw_dir=args.raw_dir,
        out_dir=args.out_dir,
        seed=args.seed,
    )
    print(result["summary_text"], end="")


if __name__ == "__main__":
    main()
