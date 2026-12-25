# Future work and bugs found after the freeze (not fixed on purpose)


- APK signature check: com.embarcadero.ACM (v1 only, MD5withRSA) reported signature_invalid, but jarsigner verifies it when weak algorithms are allowed (likely false alarm; cause not yet confirmed).
- APK signature check: com.tafaol.iraab reported signature_invalid; v1 verifies with jarsigner, v2/v3 not independently checked.
- Malicious APK detection test: protocol and 50-sample selection committed, test not run.
