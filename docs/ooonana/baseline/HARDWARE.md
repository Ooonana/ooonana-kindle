<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Hardware and recovery acceptance (proposed, not run)

Follow docs/install.en.md, docs/known-issues.en.md, docs/open-items.en.md and docs/design/diagnostics.en.md in the pinned source. No automatic flashing. HQ approval and device owner's explicit consent before physical testing; a spare PW3 is preferable.

| Gate | Evidence / acceptance |
|---|---|
| Preflight | Paperwhite 3 (7th gen, 2015), stock 5.16.2.1.1, functioning sh_integration, backup books and Android data if present, at least 2.6 GB free, battery above 40% or charger. Do not test other models. |
| Package | Verify exact pair locally against independently retained hashes/receipts; scan logs and bundle for private data. Never copy experimental package without explicit approval. Keep original known-good package available. |
| Offline install | With wireless disabled, copy both exact names directly into documents; eject/unplug data cable; tap Readom; record progress, elapsed times and error codes. Never interrupt a write on purpose on a primary device. Verify no network dependency. |
| Boot | Observe launcher and Android boot complete, record firmware and build fingerprint, Android release 8.1/API 27, ABI armeabi-v7a, kernel release and SELinux enforcing. Test with authorized USB debugging only when enabled by user; tools/verify-device.sh exit 0 required, exit 2 incomplete, exit 1 failed. Keep redacted logs. |
| Functional | Touch, power key, front light, full/partial E Ink refresh, ghosting, Wi-Fi reconnect, MTP transfer, authorized adb, app install/launch, offline reading, screen sleep/wake, reboot to Kindle OS and relaunch; confirm user files intact. |
| Repeatability | Proposed minimum 3 cold boots, 10 sleep/wake cycles, one clean install and one same-signature upgrade on spare device; no crash/hang or data loss. Record every run, not just best. |
| Performance | Compare original release vs baseline on same device and conditions: installation/boot times, page-turn median/p95 (30 turns), full-refresh visual artifacts, memory via permitted adb, 1-hour standby with same lighting/Wi-Fi settings, tools/measure-sleep-power.sh where supported. Record baseline and variance; provisional regression threshold 20% for timing only; investigate rather than silently waive. |
| Recovery | Confirm normal reboot returns to Kindle OS; retain old entry and backup. E101 wrong firmware/model, E102 battery, E104 USB, E302/303 corrupt/mismatched package, E304 incompatible data, E401 space: stop and consult upstream error table; do not bypass checks. Only test wrong firmware in host fixture. |
| Uninstall | Upstream removes android/ and documents/Readom.sh; this destroys Android apps/data/books inside Android. Backup first, only with owner approval; verify Kindle books/OS remain. If boot failure, capture android/logs when available, use upstream diagnostics; avoid blind partition writes or unverified recovery images. |

Report fields: candidate commit, asset SHA-256, signing certificate fingerprint (not private key), anonymized model, firmware, battery/free space, date, gate, pass/fail/not-run, timings, logs reference, deviations and reviewer. No serial numbers, Wi-Fi credentials or account information in repository logs. Treat Android 8.1 as old software; avoid sensitive accounts during tests. Stable status requires every mandatory gate and HQ approval. Physical testing remains NOT RUN.
