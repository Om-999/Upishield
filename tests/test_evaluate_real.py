"""Unit tests for eval.evaluate_real using in-memory fake data in tmp_path."""

import csv
from pathlib import Path
import socket

import pytest

from eval.evaluate_real import (
    collapse_unique_hosts,
    compute_detailed_metrics,
    compute_headline_recall_breakdown,
    compute_threshold_sweep,
    defang_hostname,
    evaluate_real,
    main,
    offline_guard,
    rewrite_host_only,
    wilson_interval,
)


def test_compute_detailed_metrics_exact_numbers() -> None:
    # 2 TP, 1 FP, 1 FN, 3 TN -> 7 total (3 positives, 4 negatives)
    y_true = [1, 1, 1, 0, 0, 0, 0]
    y_pred = [1, 1, 0, 1, 0, 0, 0]
    m = compute_detailed_metrics(y_true, y_pred)

    assert m["total"] == 7
    assert m["tp"] == 2
    assert m["fp"] == 1
    assert m["fn"] == 1
    assert m["tn"] == 3
    assert m["precision"] == pytest.approx(2 / 3)
    assert m["recall"] == pytest.approx(2 / 3)
    assert m["f1"] == pytest.approx(2 / 3)
    assert m["accuracy"] == pytest.approx(5 / 7)
    assert m["fpr"] == pytest.approx(0.25)
    assert m["fp_per_1000"] == pytest.approx(250.0)


def test_wilson_interval_values() -> None:
    ci1 = wilson_interval(1, 95)
    assert ci1 is not None
    assert round(ci1[0], 4) == 0.0019
    assert round(ci1[1], 4) == 0.0572

    ci2 = wilson_interval(0, 174)
    assert ci2 is not None
    assert ci2[0] == 0.0
    assert round(ci2[1], 4) == 0.0216

    ci3 = wilson_interval(50, 100)
    assert ci3 is not None
    assert round(ci3[0], 4) == 0.4038
    assert round(ci3[1], 4) == 0.5962

    assert wilson_interval(0, 0) is None


def test_printed_headline_contains_wilson_ci(tmp_path: Path) -> None:
    dataset_path = tmp_path / "dataset.csv"
    _write_fake_dataset(dataset_path)
    out_dir = tmp_path / "out"
    tranco_path = tmp_path / "missing_tranco.csv"

    report = evaluate_real(
        split="dev",
        threshold=30,
        view="full",
        dataset_path=dataset_path,
        tranco_path=tranco_path,
        out_dir=out_dir,
        sweep=True,
    )["report_text"]
    assert "Recall=0.500 (1/2, 95% CI " in report
    assert "FPR=0.0000 (0/1, 95% CI " in report
    assert "FP/1000=0.00 (0/1, 95% CI " in report


def test_offline_guard_blocks_socket_calls() -> None:
    def _attempt_dns() -> None:
        socket.getaddrinfo("example.com", 80)

    def _attempt_connect() -> None:
        socket.create_connection(("93.184.216.34", 80), timeout=1)

    with offline_guard():
        with pytest.raises(OSError, match="blocked"):
            _attempt_dns()
        with pytest.raises(OSError, match="blocked"):
            _attempt_connect()


def test_defang_hostname() -> None:
    assert (
        defang_hostname("http://evil.phish.com/secret-path?a=1")
        == "hxxp://evil[.]phish[.]com"
    )
    assert (
        defang_hostname("https://Sub.Bank.Example.XYZ/login")
        == "hxxps://sub[.]bank[.]example[.]xyz"
    )
    assert defang_hostname("not-a-url") == "[invalid-host]"


def _write_fake_dataset(dataset_path: Path) -> None:
    rows = [
        {
            "url": "https://google.com/",
            "label": "benign",
            "split": "dev",
            "source": "tranco_top1k",
            "slice": "random",
            "note": "homepage",
        },
        {
            "url": "http://192.168.1.50/very-secret-phish-path?token=abc",
            "label": "phishing",
            "split": "dev",
            "source": "phishdb_2026-12-01",
            "slice": "random",
            "note": "",
        },
        {
            "url": "https://benign-only-site.org/normal",
            "label": "phishing",
            "split": "dev",
            "source": "phishdb_2026-12-01",
            "slice": "random",
            "note": "",
        },
        {
            "url": "https://test-benign.com/",
            "label": "benign",
            "split": "test",
            "source": "tranco_top1k",
            "slice": "random",
            "note": "homepage",
        },
        {
            "url": "http://phish-test.xyz/hidden-test-path?x=9",
            "label": "phishing",
            "split": "test",
            "source": "phishdb_2026-12-01",
            "slice": "random",
            "note": "",
        },
    ]
    with dataset_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["url", "label", "split", "source", "slice", "note"]
        )
        writer.writeheader()
        writer.writerows(rows)


def test_test_once_guard_refuses_second_run_unless_forced(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dataset_path = tmp_path / "dataset.csv"
    tranco_path = tmp_path / "tranco.csv"
    out_dir = tmp_path / "out"
    _write_fake_dataset(dataset_path)
    tranco_path.write_text("1,test-benign.com\n", encoding="utf-8")

    # Missing --final must fail
    with pytest.raises(SystemExit) as exc_no_final:
        main(
            [
                "--split",
                "test",
                "--dataset",
                str(dataset_path),
                "--tranco",
                str(tranco_path),
                "--out-dir",
                str(out_dir),
            ]
        )
    assert exc_no_final.value.code != 0

    # First --final run succeeds and creates TEST_RUN_DONE.txt
    main(
        [
            "--split",
            "test",
            "--final",
            "--dataset",
            str(dataset_path),
            "--tranco",
            str(tranco_path),
            "--out-dir",
            str(out_dir),
        ]
    )
    assert (out_dir / "TEST_RUN_DONE.txt").is_file()
    assert (out_dir / "results_test_full.csv").is_file()

    # Second run without --force (even in host view) is refused
    with pytest.raises(SystemExit) as exc_second:
        main(
            [
                "--split",
                "test",
                "--final",
                "--view",
                "host",
                "--dataset",
                str(dataset_path),
                "--tranco",
                str(tranco_path),
                "--out-dir",
                str(out_dir),
            ]
        )
    assert exc_second.value.code != 0

    # --force is allowed and prints warning
    main(
        [
            "--split",
            "test",
            "--final",
            "--force",
            "--dataset",
            str(dataset_path),
            "--tranco",
            str(tranco_path),
            "--out-dir",
            str(out_dir),
        ]
    )
    captured = capsys.readouterr()
    assert "invalid" in captured.err.lower()


def test_console_output_never_contains_full_phishing_url(tmp_path: Path) -> None:
    dataset_path = tmp_path / "dataset.csv"
    tranco_path = tmp_path / "tranco.csv"
    out_dir = tmp_path / "out"
    _write_fake_dataset(dataset_path)
    tranco_path.write_text("1,google.com\n", encoding="utf-8")

    res = evaluate_real(
        split="dev",
        dataset_path=dataset_path,
        tranco_path=tranco_path,
        out_dir=out_dir,
    )
    report = res["report_text"]
    assert "very-secret-phish-path" not in report
    assert "benign-only-site.org/normal" not in report
    assert "hxxps://benign-only-site[.]org" in report
    assert "hidden-test-path" not in report


def test_three_way_recall_breakdown() -> None:
    evaluated_rows = [
        {
            "url": "http://192.168.1.10/a",
            "label": "phishing",
            "slice": "random",
            "score": 35,
        },
        {
            "url": "https://drive.google.com/phish",
            "label": "phishing",
            "slice": "random",
            "score": 10,
        },
        {
            "url": "https://evil-dedicated.xyz/login",
            "label": "phishing",
            "slice": "random",
            "score": 40,
        },
        {
            "url": "https://ignore-india-slice.xyz/sbi",
            "label": "phishing",
            "slice": "india_keyword",
            "score": 50,
        },
    ]
    top_100k = {"google.com"}
    breakdown = compute_headline_recall_breakdown(
        evaluated_rows, top_100k, threshold=30
    )

    assert breakdown["raw_ip"] == {"total": 1, "tp": 1, "recall": 1.0}
    assert breakdown["on_popular_domain"] == {"total": 1, "tp": 0, "recall": 0.0}
    assert breakdown["dedicated_domain"] == {"total": 1, "tp": 1, "recall": 1.0}


def test_rewrite_host_only_variants() -> None:
    assert (
        rewrite_host_only("http://user:pass@Example.COM:8080/path/a?x=1#frag")
        == "https://example.com/"
    )
    assert rewrite_host_only("http://192.168.1.50:80/kyc") == "https://192.168.1.50/"
    assert rewrite_host_only("http://[2001:db8::1]:443/login") == "https://[2001:db8::1]/"
    assert rewrite_host_only("https://already-clean.org/") == "https://already-clean.org/"


def test_host_view_identical_scores_and_rewritten_count(tmp_path: Path) -> None:
    dataset_path = tmp_path / "dataset.csv"
    tranco_path = tmp_path / "tranco.csv"
    out_dir = tmp_path / "out"
    tranco_path.write_text("1,clean.com\n", encoding="utf-8")

    rows = [
        {
            "url": "http://sample-host.xyz/kyc?x=1",
            "label": "phishing",
            "split": "dev",
            "source": "phishdb_2026-12-01",
            "slice": "random",
            "note": "",
        },
        {
            "url": "https://sample-host.xyz/",
            "label": "phishing",
            "split": "dev",
            "source": "phishdb_2026-12-01",
            "slice": "random",
            "note": "",
        },
        {
            "url": "https://clean.com/",
            "label": "benign",
            "split": "dev",
            "source": "tranco_top1k",
            "slice": "random",
            "note": "homepage",
        },
    ]
    with dataset_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["url", "label", "split", "source", "slice", "note"]
        )
        writer.writeheader()
        writer.writerows(rows)

    res_host = evaluate_real(
        split="dev",
        view="host",
        dataset_path=dataset_path,
        tranco_path=tranco_path,
        out_dir=out_dir,
    )
    assert "view=host" in res_host["report_text"]
    assert "Rewritten URLs (differing from original): 1" in res_host["report_text"]
    assert res_host["results_csv"].name == "results_dev_host.csv"

    with res_host["results_csv"].open("r", encoding="utf-8", newline="") as handle:
        out_rows = list(csv.DictReader(handle))
    assert out_rows[0]["score"] == out_rows[1]["score"]

    res_full = evaluate_real(
        split="dev",
        view="full",
        dataset_path=dataset_path,
        tranco_path=tranco_path,
        out_dir=out_dir,
    )
    assert "view=full" in res_full["report_text"]
    assert "Rewritten URLs (differing from original): 0" in res_full["report_text"]


def test_sweep_refused_on_test_split(tmp_path: Path) -> None:
    dataset_path = tmp_path / "dataset.csv"
    tranco_path = tmp_path / "tranco.csv"
    out_dir = tmp_path / "out"
    _write_fake_dataset(dataset_path)
    tranco_path.write_text("1,test-benign.com\n", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        main(
            [
                "--split",
                "test",
                "--final",
                "--sweep",
                "--dataset",
                str(dataset_path),
                "--tranco",
                str(tranco_path),
                "--out-dir",
                str(out_dir),
            ]
        )
    assert exc.value.code != 0


def test_sweep_table_math_exact_numbers() -> None:
    fake_rows = [
        {"label": "phishing", "score": 35},
        {"label": "phishing", "score": 15},
        {"label": "benign", "score": 25},
        {"label": "benign", "score": 0},
    ]
    table, best_f1, best_low_fpr = compute_threshold_sweep(
        fake_rows, thresholds=(15, 25, 30, 35)
    )
    by_t = {r["threshold"]: r for r in table}

    # At 15: TP=2, FP=1, FN=0, TN=1 -> P=2/3, R=1.0, FPR=0.5, FP/1000=500
    assert by_t[15]["tp"] == 2
    assert by_t[15]["fp"] == 1
    assert by_t[15]["fn"] == 0
    assert by_t[15]["tn"] == 1
    assert by_t[15]["fpr"] == pytest.approx(0.5)
    assert by_t[15]["fp_per_1000"] == pytest.approx(500.0)

    # At 30: TP=1, FP=0, FN=1, TN=2 -> P=1.0, R=0.5, FPR=0.0, F1=2/3
    assert by_t[30]["tp"] == 1
    assert by_t[30]["fp"] == 0
    assert by_t[30]["fpr"] == pytest.approx(0.0)
    assert best_low_fpr is not None
    assert best_low_fpr["threshold"] == 30
    assert best_f1 is not None
    assert best_f1["threshold"] == 15


def test_unique_host_collapsing_and_benign_fired_list(tmp_path: Path) -> None:
    dataset_path = tmp_path / "dataset.csv"
    tranco_path = tmp_path / "tranco.csv"
    out_dir = tmp_path / "out"
    tranco_path.write_text("1,clean.com\n2,hdfc.bank.in\n3,user.github.io\n", encoding="utf-8")

    rows = [
        # Two benign rows on the same domain -> collapse to 1 unique host in host view
        {
            "url": "https://clean.com/",
            "label": "benign",
            "split": "dev",
            "source": "tranco_top1k",
            "slice": "random",
            "note": "homepage",
        },
        {
            "url": "https://clean.com/login",
            "label": "benign",
            "split": "dev",
            "source": "tranco_top1k",
            "slice": "random",
            "note": "synthetic_login_path",
        },
        # Benign host that triggers 0-pt BANK-IN only (must NOT appear in benign-fired list)
        {
            "url": "https://www.hdfc.bank.in/",
            "label": "benign",
            "split": "dev",
            "source": "india_benign",
            "slice": "india_handmade",
            "note": "",
        },
        # Benign host that triggers URL-13 (+15 > 0) (MUST appear in benign-fired list)
        {
            "url": "https://user.github.io/",
            "label": "benign",
            "split": "dev",
            "source": "tranco_top1k",
            "slice": "random",
            "note": "homepage",
        },
        # Phishing row (must NEVER appear in benign-fired list)
        {
            "url": "https://phish-only.xyz/kyc",
            "label": "phishing",
            "split": "dev",
            "source": "phishdb_2026-12-01",
            "slice": "random",
            "note": "",
        },
    ]
    with dataset_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["url", "label", "split", "source", "slice", "note"]
        )
        writer.writeheader()
        writer.writerows(rows)

    res = evaluate_real(
        split="dev",
        view="host",
        sweep=True,
        dataset_path=dataset_path,
        tranco_path=tranco_path,
        out_dir=out_dir,
    )
    report = res["report_text"]
    assert "benign   | random        : rows=   3, unique_hosts=   2" in report
    assert "[UNIQUE-HOST HEADLINE slice=random] (hosts=3, phish=1, benign=2)" in report
    assert "Best by F1 (dev only, not a final result):" in report

    # Benign-fired section checks
    benign_section = report.split("--- Benign hosts where any scoring rule fired")[1]
    assert "user.github.io" in benign_section
    assert "hdfc.bank.in" not in benign_section
    assert "phish-only.xyz" not in benign_section

    collapsed = collapse_unique_hosts(
        [
            {"url": "https://clean.com/", "target_url": "https://clean.com/", "label": "benign", "score": 0},
            {"url": "https://clean.com/login", "target_url": "https://clean.com/", "label": "benign", "score": 0},
        ]
    )
    assert len(collapsed) == 1
