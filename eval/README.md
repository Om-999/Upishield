# UPIShield Real-Data Evaluation Protocol

## Overview
`eval/build_dataset.py` constructs a reproducible, leak-free URL evaluation dataset (`eval/data_real/dataset.csv`) from local raw feeds in `eval/raw/`. It operates strictly offline on local files and never fetches, opens, or visits any URL.

## Split & Integrity Rules
1. **Single domain canonicalizer (`registered_domain`):** All grouping, conflict removal, caps, and split assignments use `registered_domain(url)` backed by offline `tldextract` (including `.bank.in`).
2. **Global domain-level 50/50 split (`dev` / `test`):** Every registered domain across both phishing and benign candidate pools is collected upfront and assigned as a whole (using `random.Random(42)`) to either `dev` or `test`.
3. **Zero-overlap enforcement (`check_no_overlap`):** Before `dataset.csv` is written, `check_no_overlap(rows)` verifies that no registered domain appears in both `dev` and `test` and no registered domain has both `benign` and `phishing` labels. Any violation exits with a non-zero status code without writing `dataset.csv`.
4. **Required inputs & bucket checks:** `eval/raw/tranco.csv`, at least one `openphish_*.txt` or `phishdb_*.txt`, and `eval/raw/india_benign.txt` (unless `--no-india` is passed) are required. Any missing required file or any Tranco rank-bucket shortfall exits non-zero without writing `dataset.csv`. Shortfalls in `slice=india_keyword` are reported in `summary.txt` without failing.
5. **Conflict removal & reporting:** Tranco domains that appear in the phishing pool are skipped and listed (up to 20 registered domains) in `summary.txt`, alongside the count of phishing URLs whose registered domain is in the Tranco top 100k.
6. **Use `dev` for tuning; `test` once at the end:** All rule and threshold tuning must use `split=dev` only. Run against `split=test` **exactly once** after finalizing changes.
7. **Headline metrics (`slice=random` only):** Report primary precision, recall, F1, and false-positive rates on `slice=random` only. Report `slice=india_keyword` (noting keyword-selection bias) and `slice=india_handmade` separately.

## How to Rebuild
Place raw feeds in `eval/raw/`:
- `tranco.csv` (`rank,domain`, no header)
- `openphish_YYYY-MM-DD.txt` (one URL per line)
- `phishdb_YYYY-MM-DD.txt` (one URL per line)
- `india_benign.txt` (one URL per line; pass `--no-india` to omit)

Then run from the repository root:
```powershell
.venv\Scripts\python.exe eval\build_dataset.py
```

Outputs:
- `eval/data_real/dataset.csv` (`url,label,split,source,slice,note`)
- `eval/data_real/summary.txt` (counts per split/label/slice/source, duplicates removed, skipped lines, conflict domains, top-100k phishing count, and target shortfalls)

## Running Offline Evaluation (`eval/evaluate_real.py`)
`eval/evaluate_real.py` runs strictly **offline** (it stubs redirect resolution and WHOIS lookups and blocks `socket.getaddrinfo` / `socket.create_connection`). Because live network lookups are disabled, **only static URL rules are evaluated** (`URL-09` domain age and redirect-based rules are not evaluated).

- **Dev evaluation (for tuning):**
  ```powershell
  .venv\Scripts\python.exe eval\evaluate_real.py --split dev
  .venv\Scripts\python.exe eval\evaluate_real.py --split dev --view host --sweep
  ```
  `--view full` (default) evaluates the raw URL; `--view host` rewrites every URL to `https://<hostname>/` (dropping userinfo, port, path, query, and fragment) to remove synthetic benign scheme/path leakage. `--sweep` is allowed only on `--split dev` and prints a threshold sweep table (`5`–`60`) plus unique-host headline metrics and benign hosts where scoring rules fired.
- **Final test evaluation (run once only):**
  ```powershell
  .venv\Scripts\python.exe eval\evaluate_real.py --split test --final
  ```
  Running `--split test` requires `--final` and writes `eval/data_real/TEST_RUN_DONE.txt`. Both `--view full` and `--view host` share this guard: subsequent `--split test` runs in either view are refused unless `--force` is passed (which prints a warning that the numbers are invalid for final reporting). Per-row outputs are saved to `eval/data_real/results_<split>_<view>.csv`, and console output never prints full phishing URLs.

### Confidence Intervals (95% Wilson Score Interval)
All reported recall, false-positive rate (FPR), and FP-per-1000 numbers in `eval/evaluate_real.py` carry a 95% Wilson score confidence interval (`z = 1.96`) alongside the exact `k/n` counts. Unlike the normal-approximation Wald interval, the Wilson score interval remains well-behaved for small sample sizes and extreme proportions (including `0/n` false positives), never producing negative bounds or collapsing to zero width.
