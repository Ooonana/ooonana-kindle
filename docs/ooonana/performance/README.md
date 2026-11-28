# Phase 7 — PW3 performance and stability
Source baseline: 0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba. Assignment #21. All observations below are checked repository source or historical reports, not measurements on the Ooonana candidate. No device operations authorized now.

## Verified repository source constraints

| Source at frozen commit | Evidence | Boundary |
| --- | --- | --- |
| device/amazon/pw3/BoardConfig.mk (b51c6c5873732bf00fa2c568b08349dc70f09506) | Cortex-A9, armeabi-v7a, 512 MiB system image, 1792 MiB userdata image, dexpreopt | image budgets, not physical partition sizes |
| source-lock.json | Amazon 5.16.2.1.1 kernel member linux-3.0.35.tar.gz SHA256 fa89453deb9947700cbebde2e840230e69969549be2116a0a72331ac5d2fe6c9; AOSP android-8.1.0_r81 manifest d4ab87d25f7aa942e79e4f06b229df1f10a6aceb; ART revision 019baa4e67376ffd1968ee3c5e9b9a0008cfc014 | source pins, not actual kernel binaries or candidate runtime |
| config/android-core.config (713a2df45a649fcf2fbdee7d6ee576d3c268f978) | CONFIG_ANDROID_LOW_MEMORY_KILLER=y, CONFIG_ZRAM=y, CONFIG_SUSPEND=y, wake locks, memory cgroups | config intent; actual merged config still needed |
| device/amazon/pw3/rootdir/fstab.pw3-swap (dee71193701c49b81829433ae95b5a1a2528b691) | zram0 size 268435456 bytes, max_comp_streams=-1 because legacy interface lacks attribute | no assumption of modern zram sysfs |
| device/amazon/pw3/rootdir/init.pw3.rc (c50e9e4ae1cf8f3eed540469fa00cdbc14dd587b) | swapon_all, swappiness 100, page-cluster 0; ondemand and io_is_busy 1 after boot; dm-1/dm-2 read-ahead 32 KiB; Android libsuspend owns suspend | preserve defaults, no direct suspend or raw block writes |
| device/amazon/pw3/pw3.mk (72e7adae8699be3f1bfc7a4630190e2440672e76) | ART madvise-random=false, heap parameters, bg-dexopt=speed, ab-ota=speed-profile; speed preopt | existing measured tradeoffs; host ART patches are not runtime optimizations |
| device/amazon/pw3/rootdir/init.pw3-main.rc (f706f1080d5943cfb68e08c66ae2e5219299fe52) | cpusets and memcg setup | no blind task killing or service removal |
| device/amazon/pw3/power/power.c (e7e0f10a54c54b6dec49f4a6bc44b826ab7fda93) | launch boost on scaling_min_freq; HWC owns EPDC; power HAL blanks frontlight | no competing governor/boost/display writer |
| device/amazon/pw3/lights/lights.c (347507ac0c79fc2f79d51d5e3af1a1d789db47db) | two lot-dependent 26-step brightness tables, max77696-bl | do not infer light output from Android slider alone |
| device/amazon/pw3/health/LowBattery.h (d0434f213e96e866cc6709bf0660adeb7a0954ae) | 3450 mV no-suspend threshold; debounced low-battery shutdown | never alter safety limits |
| device/amazon/pw3/wifi/init.pw3-wifi.rc (b9a99cc9fa11bf0da9d8e069117dae2573e0328e) | ath6kl_sdio lifecycle, wlan0/nl80211 supplicant | link state not internet or reliability evidence |
| patches/android-core/0201-wario-hall-lid-input.patch and 1035-input-wakeup-events-hall-onkey.patch (paths present) | cover/wake candidate source exists; semantic audit deferred | no change to wake inputs |
| device/amazon/pw3/gralloc/framebuffer.cpp (27c6c3e17e6fd8194be29516a5ed5de03998b8ab) | PW3 panel dump has presents/a2/du/gl16/gc16/settles/failures; sent increments on accepted request | counters are not completed optical updates; process restart can reset |

Historical source: docs/design/performance.en.md describes single-core 1 GHz, 511 MB reported usable RAM, 256 MB zram, software rendering, ordinary boot versus changed-image verification, and nontrivial ART compilation costs. Those are upstream historical results, not this branch's measurements. Preserve image integrity checks even if they cost boot time. tools/measure-sleep-power.sh and tools/sleep-power-report.py already implement endpoint fuel-gauge and boottime/monotonic method; reuse their approach, do not run their root-capable path on a release build.

## Tools (future owner-authorized USB only)
Python 3 standard library, no dependencies or background process. Run tests through existing common host registry, or explicitly as python3 tools/performance/test_diagnostics.py (only GitHub Actions under current project rules). No live ADB in tests.

After HQ approves physical campaign, on the owner's host only:
```sh
python3 tools/performance/diagnostics.py snapshot --serial USB_SERIAL --incremental APPROVED_INCREMENTAL --fingerprint APPROVED_FINGERPRINT --kernel APPROVED_KERNEL --owner-authorized-usb --package org.example.reader > snapshot.json
python3 tools/performance/diagnostics.py launch --serial USB_SERIAL --incremental APPROVED_INCREMENTAL --fingerprint APPROVED_FINGERPRINT --kernel APPROVED_KERNEL --owner-authorized-usb --authorize-app-start --component org.example.reader/.MainActivity
python3 tools/performance/diagnostics.py panel-delta before.json after.json
python3 tools/performance/diagnostics.py standby before.json after.json
python3 tools/performance/diagnostics.py compare-launch baseline_ms.json candidate_ms.json
python3 tools/performance/tuning_plan.py ram-pressure snapshot.json
```

Replace placeholders with actual approved values; no live examples now. Explicit USB marker and transport ID required; reject unauthorized/network transports, wrong product, non-API27, mismatched incremental, non-enforcing SELinux. Incremental is supplied by owner and is not proof of image hash; team 3 must bind image separately. No adb root, su, remount, connect, reboot, settings writes, force-stop, cache drop, compilation, log scraping or stock storage access. Launch is an explicit user-requested app start, not a cold-start guarantee. No raw dumps or serial printed, but digest, build and package statistics are still private; keep captures local and do not commit or upload. No persistence on device. Snapshot is sequential and may disturb CPU/sleep; record collection duration and use separate trials. Unknown/denied metrics remain null or marked unavailable; missing fields inside successful output are not zeros. /proc/meminfo kB interpreted as KiB; PSS and RSS are different, PID may be reused; gfxinfo jank is Android frame timing, not E Ink optical latency. Boot uptime with boot_completed=1 is an observation after completion, an upper bound, not exact boot duration. Wi-Fi operstate is link-layer only; record manual reconnection events independently. Battery counter uses microamp-hours; reject unknown/charging/negative or reset counters and non-suspend intervals. USB polling/charging invalidates standby: collect endpoints via approved existing local/offline workflow, not a connected USB cable throughout. If endpoint unplugged status cannot be captured, no standby result. Endpoint-only checks cannot prove no mid-interval charging, screen wakes, or reconnect; owner logs required.

## Integration and security gates
Team 1: inspect exact selected kernel and enforcing policy, no new diagnostic privileges, no broad shell permissions, verify proc privacy, SELinux, seccomp, binder, network isolation and USB authorization. Team 2: export exact final kernel config, patch and binary hashes; validate legacy zram and cpufreq interface, no duplicate builds. Team 3: retain source defaults and signed images; verify ART properties, low-RAM feature, storage geometry, and receipt binding before any change. Team 5: use compositor counters and marker completion, preserve existing refresh and sleep ownership; coordinate manual visual latency and cover/frontlight tests.

Existing security ledger docs/ooonana/research/security-backport-ledger.md is the source for binder, ashmem, ASLR, seccomp, qtaguid, PMIC and EPDC backport pins and their isolated regression tools. WebView source pin device/amazon/pw3/apps/prebuilts.json: Chromium 128.0.6613.88 ARM, revision 27ac2bdb9a1a4e55dc65bb6cdc752dbfdea3b9f4; EinkBro 16.7.1. These are old components and Android 8.1/kernel 3.0.35 cannot be declared current or secure. Actual CVE applicability and compatible fix pins remain pending Team 1 review; no newly claimed fix or vulnerability exploit. Prioritize remote WebView/framework/media, binder lifetime, network teardown/permissions, storage integrity and privilege boundaries. Require exact affected source, upstream fix commit, before/after SHA256, license, patch applicability to pinned source, focused negative/positive regression and reviewed kernel/image binding; do not disable sandboxing or signature verification to update WebView. Prefer offline use until risk assessment. No new security patch in this draft.

## Continuation
See [campaign-v2.md](campaign-v2.md) for stricter identity, offline endpoint, source-format evidence, and security inventory. The original standby and launch-array modes are exploratory only; use campaign.py for matched trials and interval-bound standby evidence.
