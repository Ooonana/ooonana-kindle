# Phase 4 continuation — integration gates

HQ accepted English-first configuration and retained Chinese; provisional approval of art only. Prior PR #7 CI run 45844800203: 53 passed, 0 failed, 21 not run here, REUSE and scope passed. No new release or hardware test.

## Source audit

The Pinyin keyboard's hard-coded action labels (Go, Send, Next, Done; twice each in skb_template1.xml) and language/symbol labels in skb_template1.xml, skb_sym1.xml and skb_sym2.xml now use localized string resources. English defaults CN/EN and CN sym/EN sym distinguish input modes; Chinese equivalents retain the original wording. XmlKeyboardLoader.getString resolves resource IDs for both keys and toggle states. Key codes and Chinese punctuation are intentionally retained. Default XML resources and Java literals are enumerated by inventory.py; Java hits are review candidates, not proof of display text. Runtime inventory requires actual APK resource tables, external AOSP packages, EinkBro APK, rasterized keyboard icons, system text and installer screens. Chinese-specific dictionaries and intentional Chinese input content are not translation defects.

## Keyboard compilation contract

PinyinIME Android.mk specifies LOCAL_CERTIFICATE := shared, LOCAL_JNI_SHARED_LIBRARIES := libjni_pinyinime, LOCAL_STATIC_JAVA_LIBRARIES := com.android.inputmethod.pinyin.lib and uncompressed .dat/.dict. Manifest package com.android.inputmethod.pinyin, BIND_INPUT_METHOD service, decoder service and no requested Internet permission. Team 2 must pin SDK/API 27, NDK/ABI armeabi-v7a (verify against actual APK), AIDL and JNI build dependencies. Do not use platform/shared private keys from upstream. A build proof may be unsigned or a separate app ID with approved new signing identity; neither may replace the existing package. Team 1/3 must inventory actual APK and certificate digest, ART classes.dex and odex/vdex coupling, package settings and existing data. Retain the existing ASCII-capable zh_CN subtype until actual fresh English input selection is proven. No APK has been compiled by Team 4.

## WeRead removal

WeReadInstaller Android.mk installs a privileged APK and required privapp-permissions-wereadinstaller.xml. Manifest requests INTERNET, ACCESS_NETWORK_STATE, RECEIVE_BOOT_COMPLETED, INSTALL_PACKAGES and launcher READ_SETTINGS/WRITE_SETTINGS; BootReceiver schedules Installer; RemovalReceiver restores the launcher tile; HomeScreenCell rewrites the exact StatusActivity row using launcher provider. Removing only the APK leaves the product/layout contract inconsistent. prepare_weread_removal.py accepts an applied, pinned Launcher3 tree, validates the current layout SHA (from tools/tests/test_home_screen_entries.py), removes only the exact installer row, increments layout version 2 to 3, and stages a product makefile delta outside the source tree. It intentionally does not apply or modify the append-only patch series or old regression pins. Team 2 must apply as a new reviewed patch, update tests to assert the new keys and preserve all unrelated rows; test against applied AOSP source. The upstream layout difference mechanism adds but does not remove existing entries. Do not wipe launcher database; verify package removal handling and implement targeted stale component cleanup only if necessary, with exact component and profile checks. Do not delete user-installed WeRead, books, or /data. Actual APK/odex/vdex paths and hashes must be extracted; existing image editor is not a removal tool.

## Runtime artwork

render_runtime.py uses preinstalled ImageMagick and fontconfig without downloads or new package installations. It converts the icon to grayscale PNG, sleep to exact P5 1072x1448 8-bit (1,552,256 pixels), boot to same-size PGM **preview only**. Font selection concretizes the generic sans to DejaVu Sans; renderer version and font/source/output SHA-256 are recorded. No fonts bundled. Top 100 sleep rows must remain white for the existing dynamic status line at y=10. Final approval and reproducibility across runner versions require a pinned tool/font receipt. Existing boot handoff consumes installer BOOT text-block RLE header rather than a full-screen PGM; Team 2 must integrate actual installer screen and regenerated matching start-picture.h, preserving geometry and integrity. No generated files copied into the existing ROM.

The existing host test suite runs raster conversion in GitHub Actions and deletes temporary files after recording the receipt; there is no upload or additional workflow. Team 2 can reproduce in its quota-gated build job and carry the generated files privately. No storage quota confirmation assumed.

## Team 3 handoff

integration-manifest.json pins verified reference and locale before/after hashes from Team 3, and enumerates the blocked operations with exact known source/runtime paths and acceptance gates. Null paths/hashes denote evidence not available, never a wildcard. Only the independent Team 3 property-edit manifest is executable. Source and artwork changes do not authorize image changes. Team 5 owns Phase 5 E Ink behavior; retain the monochrome mark, panel dimensions, white top status region and existing privacy behavior, and coordinate visual changes through HQ.

The GitHub Actions step summary records the source inventory findings and raster receipt even when the host test runner suppresses successful subprocess output. A successful scratch conversion is not final visual approval or a persisted artifact.

## Independent English IME fallback

HQ directed retaining the original shared-signed PinyinIME and using a separate APK if necessary. The independent source candidate under english-ime/ uses its own package org.ooonana.inputmethod.english, public API 27, no requested permissions or native dependencies, an explicit English subtype, and non-default selection. The host tests compile the pure Java layout model, not the APK; all printable ASCII and numeric layout coverage are checked. Original PinyinIME and user settings remain untouched. Team 2 owns pinned SDK packaging and independent signing under the closed quota gate. This is a later-candidate option, not Alpha 001 scope.
