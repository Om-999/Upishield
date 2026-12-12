# Rule changelog (dev set, host view, offline, threshold 30)

| Round | Change | Recall (headline) | FP | Notes |
|---|---|---|---|---|
| 0 | Baseline | 0/150 (0.0%) | 0 | Host view removes the scheme and path leak |
| 1 | URL-13, URL-14, token-based URL-07, URL-05 raised to +30 | 23/150 (15.3%) | 0 | All 23 are raw-IP URLs (URL-05 points change). New rules fire on 19, 42 and 7 phishing rows, but none reaches 30 |
| 1b | Dev threshold sweep, no rule change | thr 5-10: 56.0% recall (FPR 2.3%); thr 15: 31.3% (FPR 0, artifact); thr 30: 15.3% (FPR 0) | - | Threshold 30 kept by design (see TEST_PROTOCOL.md) |
