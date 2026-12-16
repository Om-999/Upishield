# Test protocol (written before the test split was ever evaluated)

Rule code: git commit 33e3291 (rules, points, keywords and thresholds are frozen at this commit)
Dataset: eval/data_real/dataset.csv, SHA-256 41705F369B52003016D97C8E209F14CA6E2240F4B6D4D0C3096F067D33ED4361
Built by eval/build_dataset.py (seed 42), Tranco list ID 648YX

## What will be run, exactly once
python eval/evaluate_real.py --split test --view host --final

- Offline static rules only (URL-09 domain age and redirect rules are not evaluated).
- Headline: slice=random, threshold >= 30 (the product's Suspicious level). Secondary: threshold >= 60.
- Reported next to every number: row counts, unique-host counts, and 95 percent Wilson intervals for recall and false-positive rate.
- Recall is also broken down into raw_ip, on_popular_domain and dedicated_domain.
- india_keyword (noisy, keyword-selected) and india_handmade slices are reported separately, never mixed into the headline.

## Rules of engagement
- No rule, points value, keyword or threshold changes after this commit. Any later change is reported as post-hoc and the test numbers are not re-run for it.
- The dev sweep (docs/RESULTS_DEV_ROUND1_HOST.txt) is descriptive only. The threshold was fixed at 30 by design before the sweep.
- The test split is run once. Only the host view is run on test. The full view is discussed from dev results only.

## Known limitations
- Benign set contains Tranco pay-level domains only (homepage and /login), no legit subdomains or free-hosting sites.
- Phishing feeds are weakly labeled; some phishing sits on popular domains and cannot be separated by hostname.
- Offline mode understates live performance because URL-09 is disabled.

Note: the freeze covers engine/url_analyzer.py, data/keywords.json and data/brands.json only. The UPI and APK modules are evaluated separately (scenario tests, APK sets).

## Addendum (written before the test split was run, 2026-12-16 17:03)

- URL rule code under test: engine/url_analyzer.py and data/keywords.json, last changed in commit 1f0f40b (tag rules-frozen-v1).
- data/brands.json changed after the freeze only in APK fields (package names and certificate hashes). No URL field (domains, related_domains, keywords) changed.
- eval/evaluate_real.py (last changed in commit 618f224) gained 95 percent Wilson intervals after this protocol was written and before the test split was run. That commit changed no metric, rule or threshold.
- Reporting: for the false-positive rate the headline interval is the unique-host one (the homepage and /login rows of one benign host count once). Row-based numbers are printed as well and are labelled as less conservative.
- The only run is: python eval/evaluate_real.py --split test --view host --final. Any run with --force is post-hoc and is reported as such.
- Threshold 30 is the headline and 60 is secondary. Nothing is tuned after the result is seen.
