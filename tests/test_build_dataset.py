"""Unit tests for eval.build_dataset using in-memory fake inputs in tmp_path."""

import csv
from pathlib import Path

import pytest

from eval.build_dataset import (
    BENIGN_PER_BUCKET,
    MAX_PER_DOMAIN,
    MAX_PER_HOSTNAME,
    MAX_URL_LENGTH,
    build_dataset,
    check_no_overlap,
    main,
    registered_domain,
)


def _read_csv_rows(csv_path: Path) -> list[dict[str, str]]:
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _make_full_tranco_lines(extra_lines: list[str] | None = None) -> list[str]:
    """Generate 100 domains in each of the 4 Tranco rank buckets."""
    lines = list(extra_lines or [])
    bucket_starts = [10, 1010, 10010, 100010]
    for b_idx, start_rank in enumerate(bucket_starts):
        for i in range(BENIGN_PER_BUCKET):
            lines.append(f"{start_rank + i},benign-b{b_idx}-{i}.com")
    return lines


def test_registered_domain_multipart_and_case() -> None:
    assert registered_domain("https://SUB.Example.CO.IN/path") == "example.co.in"
    assert registered_domain("https://example.co.in/other") == "example.co.in"
    assert registered_domain("https://WWW.HDFC.BANK.IN/") == "hdfc.bank.in"
    assert registered_domain("https://hdfc.bank.in/login") == "hdfc.bank.in"


def test_check_no_overlap_raises_and_passes() -> None:
    clean_rows = [
        {"url": "https://a.com/1", "split": "dev", "label": "benign"},
        {"url": "https://b.com/2", "split": "test", "label": "phishing"},
    ]
    check_no_overlap(clean_rows)

    split_overlap_rows = [
        {"url": "https://sub1.shared.com/secret-path", "split": "dev", "label": "benign"},
        {"url": "https://sub2.shared.com/other", "split": "test", "label": "benign"},
    ]
    with pytest.raises(ValueError) as exc_info:
        check_no_overlap(split_overlap_rows)
    msg = str(exc_info.value)
    assert "shared.com" in msg
    assert "secret-path" not in msg

    label_overlap_rows = [
        {"url": "https://both-labels.org/a", "split": "dev", "label": "benign"},
        {"url": "https://both-labels.org/b", "split": "dev", "label": "phishing"},
    ]
    with pytest.raises(ValueError, match="both-labels.org"):
        check_no_overlap(label_overlap_rows)


def test_build_dataset_full_pipeline_caps_slices_conflicts_and_drops(
    tmp_path: Path,
) -> None:
    raw_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    raw_dir.mkdir()

    phish_lines = [
        "",
        "   ",
        "ftp://bad-scheme.example/file",
        "not-a-url",
        "https://too-long.example/" + ("a" * MAX_URL_LENGTH),
        "HTTP://CaseDup.example.com/Path",
        "http://casedup.example.com/Path",
        # Same domain (cap-test.com): 8 URLs -> capped at 2/host, 5/domain
        "https://a.cap-test.com/1",
        "https://a.cap-test.com/2",
        "https://a.cap-test.com/3",
        "https://b.cap-test.com/1",
        "https://b.cap-test.com/2",
        "https://b.cap-test.com/3",
        "https://c.cap-test.com/1",
        "https://c.cap-test.com/2",
        # India keyword URLs (must stay out of slice=random)
        "https://sbi-alert.example.org/login",
        "https://evil.example.net/paytm/verify",
        # Distinct phishing domains
        "https://phish-one.example.com/a",
        "https://phish-two.example.org/b",
        # Domain that also appears in Tranco top 100k
        "https://conflict-domain.com/phish",
    ]
    (raw_dir / "openphish_2026-12-01.txt").write_text(
        "\n".join(phish_lines), encoding="utf-8"
    )
    (raw_dir / "phishdb_2026-12-01.txt").write_text(
        "https://phishdb-site.example.org/claim\n", encoding="utf-8"
    )

    tranco_lines = _make_full_tranco_lines(["1,conflict-domain.com"])
    (raw_dir / "tranco.csv").write_text("\n".join(tranco_lines), encoding="utf-8")

    # Include a domain also in Tranco (benign-b0-0.com) to prove it stays in one split.
    (raw_dir / "india_benign.txt").write_text(
        "https://www.sbi.co.in/\nhttps://benign-b0-0.com/help\n",
        encoding="utf-8",
    )

    result = build_dataset(raw_dir=raw_dir, out_dir=out_dir, seed=42)
    rows = _read_csv_rows(result["csv_path"])

    # Dropped bad lines and duplicates counted
    assert result["skipped"]["phish_blank"] == 2
    assert result["skipped"]["phish_bad_scheme"] == 2
    assert result["skipped"]["phish_too_long"] == 1
    assert result["skipped"]["phish_duplicate"] == 1
    assert result["skipped"]["tranco_phishing_conflict"] == 1
    assert "conflict-domain.com" in result["conflict_domains"]
    assert result["phish_in_top100k"] == 1

    summary_text = result["summary_path"].read_text(encoding="utf-8")
    assert "conflict-domain.com" in summary_text
    assert "Tranco top-100k registered domains: 1" in summary_text

    # Zero registered domains in both splits and zero domains with both labels
    check_no_overlap(rows)

    # Per-hostname (<=2) and per-domain (<=5) caps on phishing rows
    for split_name in ("dev", "test"):
        phish_in_split = [
            r for r in rows if r["label"] == "phishing" and r["split"] == split_name
        ]
        host_counts: dict[str, int] = {}
        dom_counts: dict[str, int] = {}
        for r in phish_in_split:
            host = r["url"].split("/")[2].lower()
            dom = registered_domain(r["url"])
            host_counts[host] = host_counts.get(host, 0) + 1
            dom_counts[dom] = dom_counts.get(dom, 0) + 1
        assert all(c <= MAX_PER_HOSTNAME for c in host_counts.values())
        assert all(c <= MAX_PER_DOMAIN for c in dom_counts.values())

    # india_keyword rows never appear in slice=random
    random_phish_urls = {
        r["url"] for r in rows if r["label"] == "phishing" and r["slice"] == "random"
    }
    assert "https://sbi-alert.example.org/login" not in random_phish_urls
    assert "https://evil.example.net/paytm/verify" not in random_phish_urls


def test_build_dataset_deterministic_same_seed(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    (raw_dir / "openphish_2026-12-01.txt").write_text(
        "https://phish-a.example.com/1\nhttps://phish-b.example.org/2\n",
        encoding="utf-8",
    )
    (raw_dir / "tranco.csv").write_text(
        "\n".join(_make_full_tranco_lines()), encoding="utf-8"
    )
    (raw_dir / "india_benign.txt").write_text(
        "https://www.sbi.co.in/\n", encoding="utf-8"
    )

    out_1 = tmp_path / "out1"
    out_2 = tmp_path / "out2"
    res1 = build_dataset(raw_dir=raw_dir, out_dir=out_1, seed=42)
    res2 = build_dataset(raw_dir=raw_dir, out_dir=out_2, seed=42)

    assert res1["csv_path"].read_bytes() == res2["csv_path"].read_bytes()


def test_missing_required_inputs_and_shortfall_exit_nonzero(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    raw_dir.mkdir()

    # 1. Missing tranco.csv
    (raw_dir / "openphish_2026-12-01.txt").write_text(
        "https://phish-a.example.com/1\n", encoding="utf-8"
    )
    (raw_dir / "india_benign.txt").write_text("https://sbi.co.in/\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc1:
        main(["--raw-dir", str(raw_dir), "--out-dir", str(out_dir)])
    assert exc1.value.code != 0
    assert not (out_dir / "dataset.csv").exists()

    # 2. Missing phishing files
    (raw_dir / "openphish_2026-12-01.txt").unlink()
    (raw_dir / "tranco.csv").write_text(
        "\n".join(_make_full_tranco_lines()), encoding="utf-8"
    )
    with pytest.raises(SystemExit) as exc2:
        main(["--raw-dir", str(raw_dir), "--out-dir", str(out_dir)])
    assert exc2.value.code != 0
    assert not (out_dir / "dataset.csv").exists()

    # 3. Missing india_benign.txt fails without --no-india, succeeds with --no-india
    (raw_dir / "openphish_2026-12-01.txt").write_text(
        "https://phish-a.example.com/1\n", encoding="utf-8"
    )
    (raw_dir / "india_benign.txt").unlink()
    with pytest.raises(SystemExit) as exc3:
        main(["--raw-dir", str(raw_dir), "--out-dir", str(out_dir)])
    assert exc3.value.code != 0
    assert not (out_dir / "dataset.csv").exists()

    main(["--raw-dir", str(raw_dir), "--out-dir", str(out_dir), "--no-india"])
    assert (out_dir / "dataset.csv").is_file()

    # 4. Tranco bucket shortfall exits non-zero and does not write dataset.csv
    out_short = tmp_path / "out_short"
    (raw_dir / "tranco.csv").write_text("1,onlyone.com\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc4:
        main(["--raw-dir", str(raw_dir), "--out-dir", str(out_short), "--no-india"])
    assert exc4.value.code != 0
    assert not (out_short / "dataset.csv").exists()
