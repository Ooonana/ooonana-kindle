<!-- SPDX-License-Identifier: Apache-2.0 -->
# Phase 6A — independent launcher design, evidence and gates

## Source provenance and reference behavior

Frozen parent 0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba. AOSP lock:
android-8.1.0_r81, Launcher3 project revision
51722a312d590cd591ae53a87dcf13c113e8407d (config/aosp-8.1.0_r81-resolved.xml).
Reviewed repository patch sources, not a newly extracted/signed APK or applied AOSP tree:

- patches/aosp-launcher3/0002-pw3-use-go-package-overrides.patch:
  Launcher3Go is the selected privileged build module; it overrides Launcher3.
- 0012-pw3-one-home-screen-layout.patch: Go profile is 4x4, 60dp icons;
  default_workspace_pw3.xml. Historical patch reports APK resource verification,
  not a new Team 6 verification. com.android.launcher3 occurs in source namespace,
  not sufficient evidence of the actual candidate APK application ID.
- 0014-pw3-all-applications-on-the-home-screen.patch: visible all-apps shortcut,
  swipe-up alternative, nonremovable entry.
- 0015-pw3-layout-changes-arrive-as-a-difference.patch: incremental workspace
  additions preserve moved icons, folders and installed applications; no
  removals or reshuffling. 0016 starts installed-app placement at screen zero.
- device/amazon/pw3/overlay/packages/apps/Launcher3/res/values/config.xml:
  software Canvas. Preserve this optimization, without modifying original code.
- 0012 documents the 1072x1448 panel; actual UI density and touch testing pending.
- Existing workspace patch names DocumentsUI, Settings, EinkBro and WeReadInstaller.
  No assumption that these are installed or launchable in a candidate. Resolve
  ordinary exported activities at runtime. Do not remove or import WeRead data.
- apps/eink-center/AndroidManifest.xml verifies org.ooonana.eink and
  .MainActivity MAIN/LAUNCHER. No display backend integration is needed to open UI.

## Initial draft (historical; superseded by continuation.md)

Monochrome home, visible navigation buttons, 1–3 column grid/list,
search by label/component, 8 items per drawer page, favorites (24 cap),
last 8 successful launcher-originated activity launches, six user-selected books.
Static plain/gray backgrounds, light/dark, serif/sans, 16–28sp text,
32–64dp grayscale app icons, 48dp minimum button height. Settings are private
SharedPreferences; no wallpaper service, system theme changes or custom font files.
Home shows first eight favorites; full favorites screen handles larger sets.
Screen/query/page restore from Bundle; onResume re-queries packages to reflect
install/removal. Uninstalled components are hidden rather than launched.
No polling, automatic refresh, app animation, or network. Native Android
system transition behavior remains outside launcher control.

Recent books are not a library/reader engine. The owner selects a document
through ACTION_OPEN_DOCUMENT; the launcher forwards ACTION_VIEW with read-only
grant. Only retained grants and accepted startActivity requests become recent
entries; this does not prove the external reader rendered the book. Grant
release on eviction, removal and clear; no filesystem paths, scanning, shared
databases or broad storage permissions. Provider metadata title is bounded.
Team 7 owns full library functionality; a verified reader-hub entry point can
be linked through ordinary MAIN/LAUNCHER once available.

## Initial permission and fallback contract (historical)

Exact requested permission set empty. One exported HomeActivity with two MAIN
filters, HOME/DEFAULT and LAUNCHER. No extras or deep links interpreted.
No privileged UID, overlay, accessibility service, notification listener,
usage access, package installer, persistent process, hidden API, or EPDC control.
E Ink Center is a normal package launch; failure is a visible message.
Settings, Wi-Fi and Home selection use public Settings actions with graceful
failure. Files uses com.android.documentsui normal package launch, as named by
reference workspace patch; verify handler on actual ROM before acceptance.
Original Launcher3Go APK and workspace remain untouched; user selects original
Home app through Android Settings. Do not force default, disable packages,
clear original data or modify signed APK. Actual chooser/fallback handler and
original package/component identity require candidate image inspection.

## System-wide interface (separate gated work)

Existing SystemUI overlay config.xml already disables threaded renderer,
gradients and auto-dimming (framework patch 0022), makes bars opaque, enables
one-pull quick settings with frontlight and defaults to Wi-Fi tile only.
Review patches 0013/0015/0022/0056 with Team 3 and Team 5 before any change.
The app retains system bars and does not emulate Home/Back/Recents globally.
Notification shade layout, global Back/Home/Recents gestures, shade/recents
refresh policy and global wallpaper/font selection belong to framework/SystemUI
or separately authorized system components. First measure existing behavior;
propose separate source patch and rollback receipt, keep security boundaries and
original defaults; no framework patch or global settings change in this draft.

## Integration and verification gates

- Team 2: common test registration only; no new CI workflow. Coordinate SDK
  lane and permission contract, no manual dispatch. Team 3: signed ordinary
  APK intake, original Home retained, no default override or workspace migration.
- Team 4: visual and localization review; no copied signed artwork.
- Team 5: ordinary E Ink Center launch only; compositor hooks not called.
- Team 7: agree reader hub package and opt-in sharing contract, no duplicate library.
- Team 1: review exported HomeActivity, read-only URI lifetime and no privileges.

Host fixtures are not runtime tests. In owner-authorized integrated campaign:
verify package/signature/manifest and stock fallback; cold/warm Home return,
search, install/uninstall, favorites, missing app/reader, revoked document,
rotation, sleep/wake, process death and state restore. Test both launchers and
verify old workspace unchanged. Record physical screen renders, icon legibility
and ghosting; no unapproved EPDC writes. Use authorized device diagnostics for
PSS/RSS, launch latency, frame/update count and idle CPU; record baseline
Launcher3Go under identical apps and conditions. Proposed provisional targets
(not measured): median warm return <500ms, cold first frame <2s, steady launcher
PSS <=25MiB (revised by HQ; see continuation.md) on 512MiB PW3, no periodic work while idle. Measure at least 10 cold
and warm samples each, and after 100 app/home transitions plus sleep/wake.
Report median/p95, actual free memory and failures, not simulated figures.

Remaining: actual SDK compilation/resource linking, runtime/UI instrumentation,
SAF provider latency (metadata currently synchronous), accessibility/contrast
and icon rendering review, authentic signed candidate and HOME handler verification,
custom image wallpaper, localization, and hardware measurements. No device
compatibility claim or integration approval.
