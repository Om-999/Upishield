# Evidence timeline (local time +05:30, 2026-12-16)

Source: git commit timestamps and file modification times. Commit dates can be edited, so this is supporting evidence and not proof.

## APK false-positive test (protocol: eval/apk_test_protocol.md)
| Time | Event |
|---|---|
| 12:17 | Benign split committed (8d712b0): downloaded apps are dev, the rest are test |
| 13:05 | Protocol committed (9bfe752) |
| 13:09 | Runner committed (ca75b2e) |
| 13:20 to 13:46 | The 95 test APKs were downloaded |
| 16:47 | Result committed (e01ad7a) |

## URL test (protocol: docs/TEST_PROTOCOL.md)
| Time | Event |
|---|---|
| 16:59 | Wilson intervals added to the evaluation script (618f224), no metric changed |
| 17:03:36 | Test addendum committed (7d3e9ae) |
| 17:03:48 | Test run completed (TEST_RUN_DONE.txt: 2026-12-16T11:33:48 UTC) |
| 17:04:01 | Result committed (0b97ec6) |
