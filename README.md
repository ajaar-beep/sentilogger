# sentilogger
On-device encrypted phone logger (Rust core + Kotlin app), age-encrypted, BLAKE3 chained.

- Build: push to `main` -> Actions -> artifact `sentinel-build` (sentinel.apk, sentinel-termux, sentinel-verify.exe). Tag `vX` -> GitHub Release.
- Colab alternative: `sentinel-build.ipynb`. On-phone tests: `sentinel_tests.txt`.
- Digest decrypted logs: `python3 tools/sentinel-explain.py logs.txt -o digest.md`.
- The APK is signed with a per-build debug key: uninstall the old APK before installing a new one.
- Never commit keys. The age recipient is pushed to the phone after install (`recipient.txt`).
