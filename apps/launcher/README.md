<!-- SPDX-License-Identifier: Apache-2.0 -->
# Ooonana Launcher (Phase 6A, draft)

Independent ordinary Android API 27 home application, package org.ooonana.launcher.
Native Java 8, framework widgets, software Canvas, no Gradle, no network libraries,
no background services and no requested permissions. No stock launcher replacement,
default selection, database access, or integration authorization.

## Canonical library and wallpaper

Reader Hub (org.ooonana.readerhub/.MainActivity) owns books, recent history and
document grants. The launcher checks and sends explicit SHOW_RECENTS without
extras or data, falling back to MAIN/LAUNCHER; absent Hub is shown as unavailable.
No duplicate book picker, provider metadata or reader dispatch. Remaining legacy
records and grants are preserved locally, not transferred or deleted. Wallpaper is launcher-local: a user-selected JPEG, PNG or WebP
document is read once through the transient read grant, checked, sampled and
EXIF-normalized and atomically copied to private storage. Center crop and fit are
rendered directly without allocating a screen-sized bitmap. It is not a system
wallpaper. Interrupted scratch is cleaned before the next load/import.

Package queries and wallpaper I/O run on one lifecycle-controlled worker.
Generated monochrome letter glyphs replace arbitrary package image decoding;
text labels remain accessible. Proposed steady PSS <=25 MiB, unmeasured.

## Host tests

The existing common host suite registers the Python unittest entry point
`apps/launcher/tests/test_launcher.py`. It uses JDK 17 (Java 8 target),
Python stdlib and runner scratch. It checks pure Java model/UI state,
manifest and resource constraints, and source boundaries. It does not compile
Android UI code or exercise an Android runtime. No standalone workflow is added.

## APK contract (pending HQ)

Team 2's existing public SDK lane should add the app key `launcher`, directory
`apps/launcher`, package `org.ooonana.launcher`, exact requested permissions
empty, compile/min/target SDK 27, build-tools 34.0.0, JDK 17, Java 8. Source
root src/, resources res/, AndroidManifest.xml. AAPT2 compile/link, javac against
android-27/android.jar, D8 --min-api 27, ZIP classes.dex, zipalign; verify exact
package, SDK, permission allowlist and HOME/DEFAULT + LAUNCHER filters. Use
Team 2's reviewed SDK lock, repeatability and hash receipts. No SDK downloads,
APK build, signing, artifact uploads or physical installation authorized here.

Team 3: ordinary separate APK intake only after HQ approval; keep original
Launcher3Go and workspace unchanged. Android Home settings is the user-controlled
fallback route, subject to actual ROM handler verification.
