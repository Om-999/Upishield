"""Unit tests for eval.build_dataset using in-memory fake inputs in tmp_path."""

import csv
from pathlib import Path

from eval.build_dataset import (
    MAX_PER_DOMAIN,
    MAX_PER_HOSTNAME,
    MAX_URL_LENGTH,
    build_dataset,
)


def _read_csv_rows(csv_path: Path) -> list[dict[str, str]]:
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_build_dataset_splits_caps_slices_conflicts_and_drops(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    raw_dir.mkdir()

    # Phishing feed with bad lines, duplicates, >2 per host, >5 per domain, and India keywords.
    phish_lines = [
        "",
        "   ",
        "ftp://bad-scheme.example/file",
        "not-a-url",
        "https://too-long.example/" + ("a" * MAX_URL_LENGTH),
        # Exact duplicate differing only in scheme/hostname case:
        "HTTP://CaseDup.example.com/Path",
        "http://casedup.example.com/Path",
        # Same domain (cap-test.com) with 3 subdomains x 3 paths = 9 URLs -> capped at 2/host, 5/domain:
        "https://a.cap-test.com/1",
        "https://a.cap-test.com/2",
        "https://a.cap-test.com/3",
        "https://b.cap-test.com/1",
        "https://b.cap-test.com/2",
        "https://b.cap-test.com/3",
        "https://c.cap-test.com/1",
        "https://c.cap-test.com/2",
        # India keyword URLs (must stay out of slice=random):
        "https://sbi-alert.example.org/login",
        "https://evil.example.net/paytm/verify",
        # Additional distinct phishing domains for dev/test split coverage:
        "https://phish-one.example.com/a",
        "https://phish-two.example.org/b",
        "https://phish-three.example.net/c",
        # Domain that also appears in Tranco to test conflict removal:
        "https://conflict-domain.com/phish",
    ]
    (raw_dir / "openphish_2026-12-01.txt").write_text(
        "\n".join(phish_lines), encoding="utf-8"
    )
    (raw_dir / "phishdb_2026-12-01.txt").write_text(
        "https://phishdb-site.example.org/claim\n", encoding="utf-8"
    )

    # Tranco across all 4 rank buckets, including a conflict domain.
    tranco_lines = [
        "1,conflict-domain.com",
        "2,google.com",
        "500,wikipedia.org",
        "1500,github.com",
        "15000,benign-three.org",
        "150000,benign-four.net",
        "bad-row-no-comma",
        "notanumber,bad-rank.com",
    ]
    (raw_dir / "tranco.csv").write_text("\n".join(tranco_lines), encoding="utf-8")

    # Optional india_benign.txt
    (raw_dir / "india_benign.txt").write_text(
        "https://www.sbi.co.in/\nhttps://www.hdfcbank.com/\n",
        encoding="utf-8",
    )

    result = build_dataset(raw_dir=raw_dir, out_dir=out_dir, seed=42)
    rows = _read_csv_rows(result["csv_path"])

    # 1. Dropped bad lines and duplicates were counted.
    assert result["skipped"]["phish_blank"] == 2
    assert result["skipped"]["phish_bad_scheme"] == 2
    assert result["skipped"]["phish_too_long"] == 1
    assert result["skipped"]["phish_duplicate"] == 1
    assert result["skipped"]["tranco_phishing_conflict"] == 1

    # 2. Conflict domain must not appear as benign.
    benign_urls = [r["url"] for r in rows if r["label"] == "benign"]
    assert not any("conflict-domain.com" in u for u in benign_urls)

    # 3. No registered domain appears in both dev and test.
    from eval.build_dataset import _extract_domain_parts
    from urllib.parse import urlparse

    split_domains: dict[str, set[str]] = {"dev": set(), "test": set()}
    for row in rows:
        reg = _extract_domain_parts(urlparse(row["url"]).hostname or "")
        split_domains[row["split"]].add(reg)
    assert split_domains["dev"].isdisjoint(split_domains["test"])

    # 4. Per-hostname (<=2) and per-domain (<=5) caps on phishing rows.
    for split_name in ("dev", "test"):
        phish_in_split = [
            r for r in rows if r["label"] == "phishing" and r["split"] == split_name
        ]
        host_counts: dict[str, int] = {}
        dom_counts: dict[str, int] = {}
        for r in phish_in_split:
            host = (urlparse(r["url"]).hostname or "").lower()
            dom = _extract_domain_parts(host)
            host_counts[host] = host_counts.get(host, 0) + 1
            dom_counts[dom] = dom_counts.get(dom, 0) + 1
        assert all(c <= MAX_PER_HOSTNAME for c in host_counts.values())
        assert all(c <= MAX_PER_DOMAIN for c in dom_counts.values())

    # 5. india_keyword rows are kept out of slice=random.
    random_phish_urls = [
        r["url"] for r in rows if r["label"] == "phishing" and r["slice"] == "random"
    ]
    assert "https://sbi-alert.example.org/login" not in random_phish_urls
    assert "https://evil.example.net/paytm/verify" not in random_phish_urls

    india_phish_urls = [
        r["url"]
        for r in rows
        if r["label"] == "phishing" and r["slice"] == "india_keyword"
    ]
    assert set(india_phish_urls) == {
        "https://sbi-alert.example.org/login",
        "https://evil.example.net/paytm/verify",
    }

    # 6. Tranco domains produce homepage + synthetic_login_path in the same split.
    google_rows = [r for r in rows if "google.com/" in r["url"]]
    assert len(google_rows) == 2
    assert {r["note"] for r in google_rows} == {"homepage", "synthetic_login_path"}
    assert len({r["split"] for r in google_rows}) == 1

    # 7. india_benign rows have slice=india_handmade and source=india_benign.
    india_benign_rows = [r for r in rows if r["source"] == "india_benign"]
    assert len(india_benign_rows) == 2
    assert all(r["slice"] == "india_handmade" for r in india_benign_rows)


def test_build_dataset_deterministic_and_missing_india_benign_ok(
    tmp_path: Path,
) -> None:
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    (raw_dir / "openphish_2026-12-01.txt").write_text(
        "https://phish-a.example.com/1\nhttps://phish-b.example.org/2\n",
        encoding="utf-8",
    )
    (raw_dir / "tranco.csv").write_text(
        "10,alpha.com\n2000,beta.org\n20000,gamma.net\n200000,delta.io\n",
        encoding="utf-8",
    )

    out_1 = tmp_path / "out1"
    out_2 = tmp_path / "out2"
    res1 = build_dataset(raw_dir=raw_dir, out_dir=out_1, seed=42)
    res2 = build_dataset(raw_dir=raw_dir, out_dir=out_2, seed=42)

    assert res1["csv_path"].read_text(encoding="utf-8") == res2["csv_path"].read_text(
        encoding="utf-8"
    )
    assert res1["summary_path"].read_text(encoding="utf-8") == res2[
        "summary_path"
    ].read_text(encoding="utf-8")
