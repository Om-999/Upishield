"""Build a reproducible real-data evaluation dataset from local raw feeds.

Reads local files only; never fetches, opens, or visits any URL.
"""

import argparse
from collections import Counter
import csv
from pathlib import Path
import random
import sys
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
TRANCO_TOP_N_FOR_PHISH_COUNT = 100_000
MAX_CONFLICT_DOMAINS_REPORTED = 20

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


def registered_domain(url: str) -> str:
    """Return the lowercased registered domain for a URL using tldextract."""
    raw = url.strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or "").strip("[]").lower()
    if not host:
        return ""
    ext = _TLD_EXTRACTOR(host)
    reg = getattr(ext, "top_domain_under_public_suffix", None)
    if reg is None:
        reg = getattr(ext, "registered_domain", "")
    return (reg or host).lower()


def check_no_overlap(rows: list[dict[str, str]]) -> None:
    """Raise ValueError if any registered domain appears in both splits or both labels."""
    split_domains: dict[str, set[str]] = {"dev": set(), "test": set()}
    label_domains: dict[str, set[str]] = {"benign": set(), "phishing": set()}

    for row in rows:
        reg = registered_domain(row["url"])
        if not reg:
            continue
        split_name = row["split"]
        label = row["label"]
        if split_name in split_domains:
            split_domains[split_name].add(reg)
        if label in label_domains:
            label_domains[label].add(reg)

    split_overlap = sorted(split_domains["dev"] & split_domains["test"])
    if split_overlap:
        raise ValueError(
            "Registered domain overlap between dev and test splits: "
            + ", ".join(split_overlap)
        )

    label_overlap = sorted(label_domains["benign"] & label_domains["phishing"])
    if label_overlap:
        raise ValueError(
            "Registered domain overlap between benign and phishing labels: "
            + ", ".join(label_overlap)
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


def _validate_required_inputs(raw_dir: Path, no_india: bool) -> list[Path]:
    """Verify required raw input files exist and return sorted phishing file paths."""
    tranco_path = raw_dir / "tranco.csv"
    if not tranco_path.is_file():
        raise FileNotFoundError(f"Required input file not found: {tranco_path}")

    phish_files = sorted(raw_dir.glob("openphish_*.txt")) + sorted(
        raw_dir.glob("phishdb_*.txt")
    )
    if not phish_files:
        raise FileNotFoundError(
            f"No phishing feed files found in {raw_dir} "
            "(expected openphish_*.txt or phishdb_*.txt)."
        )

    india_path = raw_dir / "india_benign.txt"
    if not no_india and not india_path.is_file():
        raise FileNotFoundError(
            f"Required input file not found: {india_path} "
            "(pass --no-india to skip)."
        )

    return phish_files


def _load_phishing_urls(
    phish_files: list[Path], skipped: Counter[str]
) -> tuple[list[dict[str, str]], set[str]]:
    """Read, validate, and deduplicate phishing URLs from openphish_* and phishdb_*."""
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

                reg_domain = registered_domain(line)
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


def _load_tranco_pools(
    raw_dir: Path,
    phish_domains: set[str],
    skipped: Counter[str],
) -> tuple[dict[str, list[tuple[str, str]]], set[str], list[str]]:
    """Read tranco.csv, remove phishing conflicts, and track top-100k domains."""
    tranco_path = raw_dir / "tranco.csv"
    bucket_pools: dict[str, list[tuple[str, str]]] = {
        bucket_name: [] for bucket_name, _, _ in TRANCO_BUCKETS
    }
    seen_reg_domains: set[str] = set()
    top_100k_domains: set[str] = set()
    conflict_domains: list[str] = []
    seen_conflicts: set[str] = set()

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

            reg_domain = registered_domain(f"https://{domain}/")
            if 1 <= rank <= TRANCO_TOP_N_FOR_PHISH_COUNT:
                top_100k_domains.add(reg_domain)

            if reg_domain in phish_domains:
                skipped["tranco_phishing_conflict"] += 1
                if reg_domain not in seen_conflicts:
                    seen_conflicts.add(reg_domain)
                    conflict_domains.append(reg_domain)
                continue
            if reg_domain in seen_reg_domains:
                skipped["tranco_duplicate_domain"] += 1
                continue

            for bucket_name, low, high in TRANCO_BUCKETS:
                if low <= rank <= high:
                    seen_reg_domains.add(reg_domain)
                    bucket_pools[bucket_name].append((domain, reg_domain))
                    break

    return bucket_pools, top_100k_domains, conflict_domains


def _load_india_benign_entries(
    raw_dir: Path,
    phish_domains: set[str],
    skipped: Counter[str],
) -> list[tuple[str, str]]:
    """Read optional india_benign.txt and remove any phishing domain conflicts."""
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

            reg_domain = registered_domain(line)
            if reg_domain in phish_domains:
                skipped["india_benign_phishing_conflict"] += 1
                continue

            entries.append((line, reg_domain))

    return entries


def _sample_phishing_rows(
    entries: list[dict[str, str]],
    domain_to_split: dict[str, str],
    rng: random.Random,
) -> tuple[list[dict[str, str]], dict[str, int]]:
    """Group phishing URLs by pre-assigned split, cap per host/domain, and sample slices."""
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


def _sample_tranco_rows(
    bucket_pools: dict[str, list[tuple[str, str]]],
    domain_to_split: dict[str, str],
    rng: random.Random,
    benign_per_bucket: int = BENIGN_PER_BUCKET,
) -> list[dict[str, str]]:
    """Sample benign domains from each Tranco bucket and fail on shortfall."""
    rows: list[dict[str, str]] = []
    shortfalls: list[str] = []

    for bucket_name, _, _ in TRANCO_BUCKETS:
        pool = sorted(bucket_pools[bucket_name])
        rng.shuffle(pool)
        chosen = pool[:benign_per_bucket]
        if len(chosen) < benign_per_bucket:
            shortfalls.append(
                f"{bucket_name} ({len(chosen)}/{benign_per_bucket})"
            )
            continue

        for domain, reg_domain in chosen:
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

    if shortfalls:
        raise ValueError(
            "Tranco bucket shortfall (cannot meet BENIGN_PER_BUCKET): "
            + ", ".join(shortfalls)
        )

    return rows


def _format_summary(
    rows: list[dict[str, str]],
    skipped: Counter[str],
    shortfalls: dict[str, int],
    conflict_domains: list[str],
    phish_in_top100k: int,
) -> str:
    """Format dataset counts, dropped/duplicate stats, conflicts, and shortfalls."""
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
    lines.append(
        f"Phishing URLs on Tranco top-100k registered domains: {phish_in_top100k}"
    )
    lines.append(
        f"Tranco domains skipped (phishing conflict): {skipped.get('tranco_phishing_conflict', 0)}"
    )
    if conflict_domains:
        preview = ", ".join(conflict_domains[:MAX_CONFLICT_DOMAINS_REPORTED])
        lines.append(f"  Skipped conflict domains (up to {MAX_CONFLICT_DOMAINS_REPORTED}): {preview}")

    lines.append("")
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
    no_india: bool = False,
    benign_per_bucket: int = BENIGN_PER_BUCKET,
) -> dict[str, Any]:
    """Build dataset.csv and summary.txt from local raw files."""
    phish_files = _validate_required_inputs(raw_dir, no_india=no_india)
    rng = random.Random(seed)
    skipped: Counter[str] = Counter()

    phish_entries, phish_domains = _load_phishing_urls(phish_files, skipped)
    bucket_pools, top_100k_domains, conflict_domains = _load_tranco_pools(
        raw_dir, phish_domains, skipped
    )
    india_benign_entries = (
        []
        if no_india
        else _load_india_benign_entries(raw_dir, phish_domains, skipped)
    )

    phish_in_top100k = sum(
        1 for entry in phish_entries if entry["reg_domain"] in top_100k_domains
    )

    # Collect all candidate registered domains across both labels before splitting
    # so no domain can ever be assigned to both splits.
    all_domains: set[str] = set(phish_domains)
    for pool in bucket_pools.values():
        for _, reg_domain in pool:
            all_domains.add(reg_domain)
    for _, reg_domain in india_benign_entries:
        all_domains.add(reg_domain)

    domain_to_split = _assign_domains_to_splits(all_domains, rng)

    phish_rows, phish_shortfalls = _sample_phishing_rows(
        phish_entries, domain_to_split, rng
    )
    tranco_rows = _sample_tranco_rows(
        bucket_pools, domain_to_split, rng, benign_per_bucket=benign_per_bucket
    )
    india_benign_rows = [
        {
            "url": url,
            "label": "benign",
            "split": domain_to_split[reg_domain],
            "source": "india_benign",
            "slice": "india_handmade",
            "note": "",
        }
        for url, reg_domain in india_benign_entries
    ]

    all_rows = phish_rows + tranco_rows + india_benign_rows
    check_no_overlap(all_rows)

    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "dataset.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["url", "label", "split", "source", "slice", "note"],
        )
        writer.writeheader()
        writer.writerows(all_rows)

    summary_text = _format_summary(
        all_rows, skipped, phish_shortfalls, conflict_domains, phish_in_top100k
    )
    summary_path = out_dir / "summary.txt"
    summary_path.write_text(summary_text, encoding="utf-8")

    return {
        "csv_path": csv_path,
        "summary_path": summary_path,
        "summary_text": summary_text,
        "total_rows": len(all_rows),
        "skipped": dict(skipped),
        "shortfalls": phish_shortfalls,
        "conflict_domains": conflict_domains,
        "phish_in_top100k": phish_in_top100k,
    }


def main(argv: list[str] | None = None) -> None:
    """CLI entry point for building the real-data evaluation dataset."""
    parser = argparse.ArgumentParser(
        description="Build reproducible dev/test dataset from local raw feeds."
    )
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument(
        "--no-india",
        action="store_true",
        help="Allow building without eval/raw/india_benign.txt.",
    )
    args = parser.parse_args(argv)

    try:
        result = build_dataset(
            raw_dir=args.raw_dir,
            out_dir=args.out_dir,
            seed=args.seed,
            no_india=args.no_india,
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    print(result["summary_text"], end="")


if __name__ == "__main__":
    main()
