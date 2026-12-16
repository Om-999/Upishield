# APK false-positive test (pre-registered, single run)

Protocol: eval/apk_test_protocol.md (engine commit under test f1123b9, pre-registered in commit 9bfe752)
Population: 95 random Google Play apps from AndroZoo with vt_detection == 0 (clean at the time of the VirusTotal scan), not used during development
Run: python eval/run_apk_test.py, executed once on 2026-12-16

Result: test rows 95 | analysed 95 | failed 0
Flagged (score >= 30): 1/95 (1.05%), 95% Wilson interval [0.19%, 5.72%]
Level counts: Low risk 94, Suspicious 1
Rules that gave points: APK-04 on 1 app, APK-06 on 9, APK-07 on 3, APK-08 on 12, APK-09 on 1
Flagged app: com.zhiliaoapp.musically, score 38 (APK-04 20 + APK-06 10 + APK-08 8)

Reading: this measures false positives on ordinary benign apps only. It says nothing about detection of fake or malicious apps.
