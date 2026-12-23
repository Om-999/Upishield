# Data sources and what each component was evaluated on

| Component | Data | Source and snapshot | Size | Terms |
|---|---|---|---|---|
| URL, benign | Tranco standard list | List ID 648YX, downloaded 2026-12-08 | 1,000,000 domains, 800 sampled rows | Free research list, cite by list ID |
| URL, phishing | OpenPhish community feed | Snapshot 2026-12-07 | 300 URLs | Non-commercial use only |
| URL, phishing | Phishing.Database, phishing-links-ACTIVE.txt | Snapshot 2026-12-08 | 60,648 URLs | MIT repo license |
| URL, benign India | Hand-collected official URLs | Collected by me from official sites | 37 rows (26 unique hosts) | Own work |
| APK, legit | AndroZoo, Google Play market, vt_detection 0 | Catalogue snapshot, research key | 32 brand APKs (of 34 planned; 2 server read errors), 55 dev apps, 95 test apps | Research use only, not redistributed |
| APK, legit | APKs pulled from my own phone (Play Store installs) | 2026-12 | 2 apps | Own device |
| UPI/QR | 18 hand-written scenarios from documented scam patterns | eval/upi_scenarios.csv | 18 | Synthetic, fake VPAs only |

Not yet evaluated on real data: APK detection of real malicious apps, QR decoding of real images. Repackaging and tampering was tested on BHIM only. The Chrome extension was tested manually.
Raw data is kept in eval/raw/ and samples/ and is git-ignored. Scripts, protocols, result files and split hashes are committed.
