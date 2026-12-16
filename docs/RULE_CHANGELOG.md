# Rule changelog (dev set, host view, offline, threshold 30)

| Round | Change | Recall (headline) | FP | Notes |
|---|---|---|---|---|
| 0 | Baseline | 0/150 (0.0%) | 0 | Host view removes the scheme and path leak |
| 1 | URL-13, URL-14, token-based URL-07, URL-05 raised to +30 | 23/150 (15.3%) | 0 | All 23 are raw-IP URLs (URL-05 points change). New rules fire on 19, 42 and 7 phishing rows, but none reaches 30 |
| 1b | Dev threshold sweep, no rule change | thr 5-10: 56.0% recall (FPR 2.3%); thr 15: 31.3% (FPR 0, artifact); thr 30: 15.3% (FPR 0) | - | Threshold 30 kept by design (see TEST_PROTOCOL.md) |
| test | Single pre-registered run (host view, offline, threshold 30) | 18/146 unique hosts (12.3%, 95% CI 7.9-18.6%) | FP 0/226 (upper 1.67%) | All true positives are raw-IP URLs (19/19). Hostname-based phishing 0/131. Round 1 added no extra true positives at the threshold. Rules frozen at tag rules-frozen-v1 |
