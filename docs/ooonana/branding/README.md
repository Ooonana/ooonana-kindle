# Phase 4 — English-first branding

> **HQ checkpoint, 2026-12-01:** Alpha 001 reference-derived packaging and English keyboard SDK compilation are accepted. The owner approved the replacement default sleep design after a non-production 1072 × 1448 visual preview; the [exact SVG](https://github.com/Ooonana/ooonana-kindle/blob/f829952ed2f7439603c7d4fc01697bfec5c299f4/docs/ooonana/branding/alpha-002/owner-sleep.svg) is frozen. Do not reuse historical PR #15 PGM or PNG hashes as the new runtime output. Official production rendering, runtime output identity, rights and notice review, and image-edit authorization remain pending. Preserve Chinese sleep artwork, existing wake/status behavior and PinyinIME; PRs #15 and #29 remain frozen. User-customizable sleep screens are a later Phase 6 goal, not a current feature. See [current HQ status](../STATUS.md).

Status: source-level candidate; NOT an integrated ROM or device-tested release. HQ issue #6 governs this work. Base: 7a0c7a33f70d6a3e961f60b259d7650e9b29c164. Upstream main inspected: hbyxabc/readom at 1ff87b990ee4fbd4f5606364b552996f0c27d910 (tree b62d0878d84a6824626f1acbb00ab315d176a5b3, 1151 entries, not truncated). Exact contents below were inspected in the private baseline, not assumed to match any particular release APK.

## Implemented source changes

- device/amazon/pw3/pw3.mk: PRODUCT_LOCALES now en_US zh_CN. Android product build should default to en-US on fresh data; retain Chinese. Existing user locale must not be silently overwritten. This is not proof of the actual reference image's locale.
- device/amazon/pw3/apps/PinyinIME/res/values/strings.xml: translate setting_others and setting_others_summary; preserve their Chinese resources in values-zh-rCN/strings.xml.
- PinyinIME InputModeSwitcher.java: English initial previous/recent language mode, including hardware-keyboard fallback. Existing unset soft mode already falls through to English; numeric, password, URI modes and manual language toggle unchanged. Keep existing ASCII-capable zh_CN subtype and default bool pending device tests; a standalone English IME or explicit en_US subtype requires compatibility review. No new dependencies or network permission.
- identity.json: proposed display identity Ooonana Kindle, v0.1.0 Alpha, original Readom attribution and explicit unchanged library entry name.
- art/: original monochrome SVG concept assets, not runtime files. Three-ring open-book mark, high-contrast white background, portrait boot and sleep screens. HQ design approval required. No third-party images, fonts bundled, or Amazon logos. Fonts in SVG are generic previews; Team 2 must pin a licensed renderer/font for any actual raster output.
- installer-copy.json: proposed English copy, not wired into installer; actual library entry remains Readom until coordinated.

## Inventory and integration contract

| Surface | Verified baseline location and finding | Proposed action / gate |
|---|---|---|
| Default locale | device/amazon/pw3/pw3.mk PRODUCT_LOCALES | Source changed. Team 3 inventory actual build.prop and property precedence (ro.product.locale); only approved hash-bound edit on disposable image. Existing persist.sys.locale takes precedence. |
| About / identity | same makefile PRODUCT_BRAND Readom for user, PW3LocalPort for development; PRODUCT_MODEL and PRODUCT_MANUFACTURER used by apps | Preserve these identity fields, build fingerprint, USB and boot IDs. Display-only product name via a separately reviewed resource. |
| Settings | device/amazon/pw3/overlay/packages/apps/Settings/res/values/strings.xml already has Security; framework overlay default global_action_restart is Restart to Kindle | Preserve recovery wording. Audit actual Settings and framework-res resource tables for default English. |
| Launcher | patches/aosp-launcher3/0004-pw3-search-bar-searches-the-web.patch sends explicit ACTION_WEB_SEARCH, 0010-pw3-home-screen-applications.patch adds org.readom.wereadinstaller.StatusActivity, browser, files and Settings | Preserve layout for alpha unless coordinated removal of WeRead. Verify resolved handler and hint translations; never silently send queries to a fixed provider. |
| Search/browser | device/amazon/pw3/apps/EinkBro/PW3-SOURCE.md records unmodified EinkBro 16.7.1, info.plateaukao.einkbro, minSdk 24; browser name overlay device/amazon/pw3/apps/BrowserName | Actual browser defaults not verified; inspect pinned APK/config. Recommend browser user choice, not hardcoded China-only provider. Keep WebView. |
| China-specific app | pw3.mk adds WeReadInstaller, which downloads Tencent WeRead on first network; release itself does not carry WeRead per source comment | Candidate removal only after Team 1/3 inventory privileged manifest, receivers, permissions allowlist, launcher layout and existing data migration; remove installer and stale shortcut together, not the user's books or app data. Preserve Pinyin and CJK fonts for multilingual readers. |
| Connectivity | device/amazon/pw3/overlay/frameworks/base/packages/SettingsProvider/res/values/defaults.xml uses google.cn/generate_204 and gen_204 | Evaluate globally reachable endpoints and offline behavior separately; don't disable network validation or change existing settings unconditionally. No Google services added. |
| Sleep | device/amazon/pw3/sleep/Android.mk, sleep-en.pgm and sleep-zh.pgm installed under /system/usr/share/pw3/; sleep/README.md describes locale selection and P5 exact panel dimensions | Convert approved artwork to 1072x1448 8-bit P5, verify byte count/gray range and file metadata. Preserve existing sleep implementation, privacy and Chinese screen until reviewed. |
| Boot | boot/handoff-init/make-start-picture.py, generated start-picture.h; installer/screens/render_screens.py | Asset concept only. Team 2 regenerates actual coupled artwork/headers and tests. Do not replace a header or signed boot component independently. |
| Installer | installer/screens/render_screens.py bilingual copy names Readom library entry and provides recovery guidance | Keep correct entry and error codes; proposed copy only. Offline flow owned by Team 2. |

## Team handoff

Team 1: provide release SHA, extracted file/resource/IME inventory, signer and dex metadata, and any unexpected Chinese fallbacks. Review precise dependency graph before removal.

Team 2: pin renderer, font and SDK versions, build standalone candidate IME only with approved signing plan; return reproducible artifact hashes and API 27 compatibility evidence. Regenerate installer screens and bindings together, retain all error handling and upstream notices. No full AOSP build requested.

Team 3: start with verified reference; do not blindly copy build.prop or any APK. Record original SHA-256, property origin, owner/mode/xattrs and SELinux labels. For APKs record package, original signer, shared UID, privileged permissions, resource IDs, dex and odex/vdex compatibility. Refuse modified replacements if original signing identity or compatible integration cannot be established. Do not use upstream private keys, disable checks or delete optimized code to force a boot. Preserve recovery and original reference. Return changed paths, pre/post hashes and actual metadata verification. No hardware or bootable claims.

HQ: approve artwork, user-facing name, English first boot and removal policy. No device identifiers changed. Branding of the library entry and About page is not implemented. Keep root READMEs and upstream notices.

## Verification

Host CI runs python3 docs/ooonana/branding/verify.py through the existing test runner. It checks the source locale, exact translated resource IDs, absence of Han characters in inspected default strings, retained Chinese locale values, keyboard mode defaults and asset metadata. It cannot certify all UI strings or runtime behavior.

Future acceptance: inspect compiled locale and resource coverage, fresh and existing data boot separately, type English Wi-Fi password and ordinary text, toggle Chinese, check numeric fields, launcher/web search with and without network, recovery labels, correct portrait PGM display and package integrity. Physical acceptance deferred. The upstream reference is retained; no image, signing key, boot config, release or device data was changed by this branch.

## Continuation

See [continuation](continuation.md) and [integration manifest](integration-manifest.json) for the expanded keyboard inventory, staged WeRead removal, runtime raster tool and Team 3 gates.
