# Phase 1 — Android, E Ink, hardware and localization

Audit date: 2026-11-26. Source baseline: `557de93f404bec6b788cf4a4a58238478c3d0399`. Line references refer to this revision. Source paths are relative to repository root; use the [pinned tree](https://github.com/Ooonana/ooonana-kindle/tree/557de93f404bec6b788cf4a4a58238478c3d0399) to inspect them. Static review only; no build or device test performed by Team 1. Upstream reports are not independent verification.

## Android build map

AOSP 8.1.0 r81 is pinned in config/aosp-8.1.0_r81-resolved.xml; source-lock.json holds external input provenance. tools/sync-aosp.sh, tools/apply-patch-series.py, tools/build-aosp-system.sh and tools/export-aosp-images.py are build pipeline entry points (inventory). device/amazon/pw3/AndroidProducts.mk points to pw3.mk, which inherits core_base.mk (L2) and Go 512 defaults (L38). BoardConfig.mk L1–16 defines ARMv7-A NEON/Cortex-A9, 32-bit binder, HWC1 and lack of sync framework. pw3.mk L226–250 sets product identity, tablet, resource density and locales; L291 sets speed dexpreopt; L307–308 gates release key selection. device/amazon/pw3/manifest.xml declares HAL interfaces; rootdir/init.pw3*.rc, fstab.pw3* and ueventd.pw3.rc configure startup/device access.

The audited tree has 88 blobs under patches/android-core (84 .patch files; remainder provenance; see inventory), 72 framework-base patch blobs, 9 framework-native, 20 Launcher3, 9 Settings, 11 system-core, 4 Wi-Fi framework, 7 wificond, 3 SwiftShader, 5 PackageInstaller. Do not equate blob count with applied patch count; inspect patches/projects.txt and the series application scripts. Kernel examples: 0001-aosp30-binder-ashmem-selinux-hooks.patch, 0003-rinando-oreo-binder-contexts-sg.patch, 0005-seccomp-filter-tsync-arm-nnp.patch and 1010-arm-mmap-base-aslr.patch under patches/android-core. This is a backport of Oreo kernel contracts to 3.0, not a mainline Android kernel. Framework patch subjects cover window retention, launcher performance, USB and policy. AOSP full source and patch application results are not inspected.

## E Ink pipeline

| Stage | Evidence |
| --- | --- |
| CPU HWC1 composition | device/amazon/pw3/composer/composer.cpp L3, L32–80, L140–148, L241–252, L644–683: luma canvas, damage tracking, GLES fallback for unsupported layers; L550 scheduling pulse is not physical panel refresh. |
| Pixel conversion | device/amazon/pw3/epdc/Luma.cpp L27–102: scalar/NEON RGBA/BGRA conversion and alpha blending; Tone.cpp L9–38 derives panel luminance for 16 levels; Dither.cpp L8–26 nearest-level error diffusion, used for sleep image in framebuffer.cpp L434–441. |
| Refresh policy | device/amazon/pw3/epdc/Panel.cpp L12–78 ordered threshold and level mapping; L161–246 damage-driven updates; L274–327 A2/DU/GL16/GC16 selection and accumulated ghosting debt; Panel.h L85 fullEvery defaults to 20. |
| Driver submission | device/amazon/pw3/gralloc/framebuffer.cpp L109–142 reads runtime policy; L153–160 submits waveforms; L517–543 checks framebuffer and Android EPDC ABI, maps pixels and configures update scheme. EpdcAbi.h and EpdcContract.h are ABI review targets. |

Current controls: debug.pw3.epdc.fast, a2, dither, direct_percent, page_percent, move_percent, clean, contrast, exact, full_every and settle_ms (framebuffer.cpp L109–142). GL16 default, GC16 optional; settle 350 ms default clamped 50–5000; fullEvery 20 from Panel.h; REAGL removed because it relied on proprietary driver. A2/DU are fast black/white paths, GL16 grayscale partial, GC16 clearing waveform. Do not promise panel FPS from compositor vsync.

**P1 recommendation:** Add a privileged, validated UI for presets (quality/balanced/fast), full-refresh action and safe per-app policy; avoid raw global property write access for apps. Use host tests device/amazon/pw3/epdc/tests/panel_test.cpp, dither_test.cpp, luma_test.cpp, composer/tests/luma_compose_test.cpp, gralloc/tests/recover_test.cpp; collect physical ghosting, page latency and power with tools/ghosting-ab.sh and tools/panel-chart/. #1 reports recoverLocked never exercised by a real failure. Fault injection must stay in test builds.

## Drivers and device boundaries

- Display: patches/android-core/0400-device-owned-epdc-waveform.patch, 0401-epdc-valid-temperature.patch, 1020-epdc-sleepable-dma-allocation.patch, 1021-epdc-honor-device-dma-mask.patch, 1030-epdc-android-queue-snapshot-requests.patch. These names identify review targets; actual stock driver source is external.
- Frontlight: device/amazon/pw3/lights/lights.c L25–61 chooses calibration table using MAX77696 ADC; L81 writes brightness. power/power.c L22/L52 uses backlight and CPU frequency paths. Do not reuse table on another panel blindly.
- Battery and sleep: health/healthd.cpp, fuelgauge/FgState.cpp, epdc/SleepText.cpp, power/power.c; kernel 0200-android-power-supply-abi.patch, 0201-wario-hall-lid-input.patch and 0820-android-pmic-complete-i2c-transfers.patch. Investigate #9, #11, #30; charge indication is not proof of charging control.
- Touch/key input: input/cyttsp4_mt.idc, input/max77696-onkey.kl; 0311-android-disable-touch-loader.patch and 1035-input-wakeup-events-hall-onkey.patch. Test rotation, sleep wake, long press and input latency.
- Wi-Fi: wifi/wifi.mk L3–13 sets wlan0 and wificond/supplicant; wifi/init.pw3-wifi.rc; 0310-android-ath6kl-firmware-policy.patch, 1045-wifi-enable-waits-for-card-detection.patch, patches/aosp-wificond/. Keep board-dependent firmware/driver assumptions isolated.
- USB: rootdir/init.pw3.usb.rc L7–30, L56–78 uses USB-only authenticated ADB and FunctionFS readiness; kernel 1040-android-gadget-mtp-ptp-functionfs.patch. tools/kernel-hardware/adb-contract/REPORT.md provides existing audit targets.

## Localization and customization

English already exists: pw3.mk L243–246 sets zh_CN en_US, with Simplified Chinese first. Reverse ordering after confirming product defaults and upgrade behavior; do not remove Chinese strings by default. Product branding L232–239 is distinct from device model/manufacturer and build identity. Keep package IDs and platform signing stable unless migration explicitly planned.

Review paths: device/amazon/pw3/overlay/frameworks/base/core/res/res/values/strings.xml and values-zh-rCN/strings.xml; overlay/packages/apps/Settings/res/values/strings.xml and values-zh-rCN/strings.xml; apps/BrowserName/res/values/strings.xml; apps/PinyinIME/res/values/strings.xml; apps/WeReadInstaller/res/; installer/screens/render_screens.py; boot/handoff-init/make-start-picture.py; sleep/make-sleep-picture.py; launcher-icons/make_icons.py; docs/img/wordmark*.svg; patches/aosp-launcher3/. Source-backed priority is locale ordering and user-facing name, then English keyboard default and optional WeRead; don't remove PinyinIME without confirming Latin keyboard availability. Verify stock library script name, installer prompts, boot artwork, sleep, home, Settings, MTP name and upgrade. device/README.md L34–42 warns that new framework resource identifiers invalidate boot ART files; prefer changing existing values and compare build artifacts byte-for-byte. Add English screenshot and locale fallback tests. No functional changes made.
