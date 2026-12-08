# UPIShield Real-Data Evaluation Protocol

## Overview
`eval/build_dataset.py` constructs a reproducible, leak-free URL evaluation dataset (`eval/data_real/dataset.csv`) from local raw feeds in `eval/raw/`. It operates strictly offline on local files and never fetches, opens, or visits any URL.

## Split & Reporting Protocol
1. **Domain-level 50/50 split (`dev` / `test`):** Every registered domain is assigned as a whole (using `tldextract` and `random.Random(42)`) to either `dev` or `test`. No registered domain ever appears in both splits, and benign/phishing domain conflicts are removed before sampling.
2. **Use `dev` for tuning:** All rule adjustments, keyword updates, and threshold tuning must be performed exclusively on `split=dev`.
3. **Use `test` once at the end:** `split=test` is a held-out evaluation set. Run against `split=test` **exactly once** after all rule and threshold changes are finalized.
4. **Headline metrics (`slice=random` only):** Report primary precision, recall, F1, and false-positive rates using **only** `slice=random` rows (stratified Tranco benign domains + non-keyword-selected phishing URLs).
5. **India slices reported separately:**
   - `slice=india_keyword`: phishing URLs selected because their hostname or path matched an India-specific keyword (`sbi`, `hdfc`, `icici`, `paytm`, `phonepe`, `upi`, `kyc`, etc.). **Note:** Because these rows were selected by keyword, metrics on this slice are biased by keyword selection and must not be mixed into headline numbers.
   - `slice=india_handmade`: hand-collected benign Indian URLs from `eval/raw/india_benign.txt`.

## How to Rebuild
Place raw feeds in `eval/raw/`:
- `tranco.csv` (`rank,domain`, no header)
- `openphish_YYYY-MM-DD.txt` (one URL per line)
- `phishdb_YYYY-MM-DD.txt` (one URL per line)
- `india_benign.txt` (optional, one URL per line)

Then run from the repository root:
```powershell
.venv\Scripts\python.exe eval\build_dataset.py
```

Outputs:
- `eval/data_real/dataset.csv` (`url,label,split,source,slice,note`)
- `eval/data_real/summary.txt` (counts per split/label/slice/source, duplicates removed, skipped lines, and target shortfalls)
