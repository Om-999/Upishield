# APK false-positive test protocol (written before the test set is downloaded)

Engine commit under test: f1123b9075632a056964ad2d28fadcb6b8cccb7c
Any later change to engine/ or data/brands.json means the result is no longer
the pre-registered one and must be reported as post-hoc.

## Data
- Test set: the 95 rows with split=test in eval/apk_benign_split.csv (committed
  in 8d712b0 before any download). None of them has been downloaded or analysed.
- Source: AndroZoo, Google Play market, vt_detection == 0 at catalogue snapshot,
  APK size <= 90 MB, random sample (seed 42). Dev set (55 apps) is not used.

## Primary metric
- A test app is "flagged" if its score >= 30 (levels Suspicious, High risk or
  Unverified with score >= 30). Threshold 30 is fixed now.
- Primary result: flagged / analysed, with a 95% Wilson interval.
- Secondary: level counts, which rules gave points, the list of flagged apps.

## Rules of the experiment
- One run only. Failures (download or analysis errors) are reported, not replaced.
- No rule, weight or allowlist is changed after seeing test results. If a bug is
  found, it is reported, fixed in a separate commit, and any re-run is labelled
  post-hoc.
- All results are reported, whatever they are.

## Known limits (to be stated in the report)
- Benign label is vt_detection == 0 at one point in time, not a guarantee.
- The sample is mostly small, obscure apps and under-represents large banking
  and payment apps (size cap, random selection).
- These apps are not pinned brands, so no certificate verification applies.
- Result measures false positives only. It says nothing about detecting malware.
