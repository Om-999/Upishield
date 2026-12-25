# APK malicious detection test (written before selection and download)

Engine commit under test: f1123b9 (engine/ and data/brands.json)

## Data
- AndroZoo catalogue snapshot eval/raw/androzoo_latest.csv.gz
- vt_detection >= 10, vt_scan_date 2022 or later, APK size <= 90 MB, any market
- One APK per package, 50 packages, deterministic random order (seed 42)

## Metric
- Detected = score >= 30. Result: detected / analysed, 95% Wilson interval.
- Secondary: detected at score >= 60, level counts, rules that gave points.
- VirusTotal lookup (APK-12) is disabled, because VirusTotal defines the labels.

## Rules
- One run. Failed downloads or analyses are reported, not replaced.
- No rule or weight changes after seeing results.

## Limits
- VirusTotal labels include adware and are not all banking malware.
- The benign test used Google Play only; this sample uses any market.
