<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# E Ink engineering contract — Phase 5 draft

## Source evidence
Project base 3e9739749e2f819d574745f9e37a6fe916c1bb17; Readom main 1ff87b990ee4fbd4f5606364b552996f0c27d910. Identical blobs checked in both repos: framebuffer.cpp 27c6c3e17e6fd8194be29516a5ed5de03998b8ab, Panel.h 081d489571e0f0d6d69491777f9795fa3fb47792, Panel.cpp 5cda15b39d3fcce7d1b88441d1b90d4d271e9519, tools/ghosting-ab.sh 1f71d64f90c6dbd9b437a91c8564440919de25de, property_contexts cf79b92a777891e38b02a78ea9af75185358830d, lights.c 347507ac0c79fc2f79d51d5e3af1a1d789db47db. Source only; no equivalence to v0.1.0 binaries established.

The composer writes luma to Panel canvas, gralloc maps 8-bit fb0 and submits explicit regions via EPDC queue-and-merge. Panel converts luma to levels, chooses waveforms, tracks shown/target and pending settle work. framebuffer.cpp 109–142 loads policy at device initialization (544) and every 16 presents (183; first present also reads). Reads are not atomic across properties. getprop readback is raw property storage, not effective state or hardware proof.

| Suffix under debug.pw3.epdc. | Type / source default | Source clamp or behavior | App range |
|---|---|---|---|
| fast | bool true | enables motion first pass; false still permits exact BW DU/A2 | 0/1 |
| a2 | bool true | eligible non-page BW changes; never forced A2 | 0/1 |
| dither | bool true | ordered 4×4 threshold on first pass vs plain 127 | 0/1 |
| direct_percent | int 0 | 0–101; idle exact when span >= threshold, 101 disables this condition | same |
| page_percent | int 50 | 1–100; changed bounding box defines page and A2 eligibility | same |
| move_percent | int 50 | 0–101; first pass requires span >= threshold; 101 prevents it | same |
| clean | bool false | second pass GC16 for touched former-grey regions, not full refresh | 0/1 |
| contrast | int 12 | 0–1000; below 2 evenly spread; change invalidates panel, next present GC16 | same |
| exact | string gl16 | only gc16 selects GC16; everything else GL16; grey page waveform | gl16/gc16 |
| full_every | int 20 (GL16), 0 (GC16) | positive unchanged, nonpositive 0; debt saturates at 255, so >255 cannot trigger from count alone | 0–255 |
| settle_ms | int 350 | 50–5000; settling delay after last update | same |

Panel.cpp 201 combines fast, idle direct and move conditions; fast preset is not forced A2. Regional debt uses 128px tiles; some first-pass updates bypass charge(), so not literally every physical update. Contrast-triggered invalidation is not a manual refresh API. GC16 selection applies to grey pages, small grey changes GL16. No REAGL in this source. Proposed presets (all 11 explicit fields in Policy.java): Balanced matches defaults; Quality disables fast/A2 and enables clean, interval 12; Fast lowers move to 10, raises direct to 101 and settle to 500, interval 30. All are uncalibrated on candidate hardware.

## Authorization
Device property_contexts has sys.pw3., persist.pw3.usb. and vendor.pw3.wifi.modules entries, not debug.pw3.epdc.*. pw3_render.te grants SurfaceFlinger rendering and battery read permissions, no app property writer. Actual merged AOSP policy, build type, property labels and binary behavior unknown. ghosting-ab.sh uses adb shell su 0 sh -c on a development build, not proof of ordinary shell permissions. Do not use it as production backend. No hidden SystemProperties API, su, root daemon, writable framebuffer or network ADB in this app.

Team 1 review: inspect actual merged property contexts, enforcing status and property service allow rules for untrusted_app, shell, SurfaceFlinger and proposed service domain. Verify each property on authorized hardware with readback and AVC logs; do not broaden debug_prop wholesale. Proposed service: typed binder calls getCapabilities/read/apply/reset, fixed field IDs and ranges, bounded rate, serialized requests, caller UID plus dedicated signature permission and explicit owner authorization, no arbitrary commands/paths, no network or exported unprotected IPC. Separate narrow property type and allow rules if permitted by platform neverallows; no policy changes in this PR. No service shipped, signing key or Shizuku assumed. App stores desired state only, never auto-applies at boot; restore means local Balanced values. Eventual service must snapshot, verify and rollback; multi-property writes remain non-atomic unless compositor protocol changes.

## Feature boundaries
- Frontlight: lights/lights.c maps Android 0 off and 1–255 to 26 board steps with two AIN1-selected tables, then writes max77696-bl. Use Android window brightness only, reset on stop; no direct sysfs, global WRITE_SETTINGS or promise of exact physical step. Global slider deferred.
- Full refresh: Panel::invalidate/repaint can schedule GC16 with compositor-owned state. Design explicit bounded request, queue under existing display lock and acknowledge completed marker; never race fb0 or toggle contrast as a hack.
- Per-app: requires authorized foreground identity and service arbitration for split-screen, overlays, sleep and fallback; no accessibility or usage surveillance implemented.
- Scroll: source already detects changed-region span, panel busy/idle and settling; Fast adjusts thresholds but no app-specific automatic scroll override. Future compositor signal or explicit opt-in, with hysteresis, expiry and reset.
- Quick Settings: launcher tile protected by BIND_QUICK_SETTINGS_TILE, not an active profile toggle. No background writes.
- No custom animation or network; platform scroll/ripple behavior not fully suppressed or device-tested. Monochrome icon is provisional for Team 4 review.

## Build and acceptance
Team 2: standalone aapt2/javac/d8/zipalign script uses API 27 platform and proposed 34.0.0 build-tools; verify SDK hashes, JDK and signing policy before approved quota run. No new workflow, dependency download or heavy job requested. Team 3: ordinary APK only, no privileged placement or existing ROM changes; separate Phase 5 candidate after HQ approval. Team 4: review visual identity. HQ: merge/release gate. Tests authored, not automatically executed by existing host runner; existing panel test source checked (panel_test.cpp bf4ca0efef057b2cef7a6b2344ceab3eb2469279) covers A2/DU, GC16, regional debt and settling; obtain actual CI results before claiming execution.

Hardware acceptance (deferred): owner-approved PW3, known image/hash and recovery plan; verify build type, USB authorization and SELinux enforcing; record getprop snapshot, device serial locally and SurfaceFlinger PW3 panel counters. Trial tool requires explicit USB serial, USB transport marker and owner flag; only canonical raw values (or empty) can be restored, noncanonical values cause refusal. Trial writes through authorized shell only, reads back each, retains exclusive recovery snapshot and restores in finally. Observation is bounded to 120 seconds on a POSIX terminal; ADB calls each time out after 8 seconds. Custom JSON trials require all 11 canonical string values. Disconnect, kill, permission loss or concurrent writers can prevent restoration; retain snapshot and re-run restore only on same device. Do not interpret blank as deleting the property; it restores empty/default semantics. Do not run now. Do not upload serials/snapshots. Test readback, at least 16 presents, counters before/after standardized page turns, typing and scrolling, grayscale photos, ghosting/flash frequency, standby and wake, frontlight preview and restore, local persistence after app restart, denied shell writes, rollback and reboot. Physical observer records visible response; property values alone cannot pass. App startup, tile on lock screen, invalid inputs, rotate/stop, and absence of auto-apply must also be verified. No release readiness until all required checks and HQ review.

Example later, after owner authorization: python3 apps/eink-center/tools/adb_policy.py trial --serial USB_SERIAL --authorized-usb --profile BALANCED --snapshot /private/path/before.json. Use restore with the same serial and snapshot if interrupted. The tool is not invoked by CI.
