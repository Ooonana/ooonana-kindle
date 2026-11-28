<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Phase 6A — final source and APK compilation contract

Review candidate: draft PR 24, branch team/phase6-launcher, frozen merge base
0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba. Pin the exact final reviewed head
in the approval; do not build against a moving branch. Previous host CI
46114855742 job 140886260863 for a44d1a6cfae1d1cf12cbd797fe653915f5ba189e:
actual logs show launcher OK and 54 passed, 0 failed, 21 not run. New
source needs its own ordinary PR CI. No Android compilation yet.

## Team 2 intake

Canonical directory apps/launcher; proposed lane key launcher; package
org.ooonana.launcher, versionCode 1, versionName 0.1.0-alpha. Public SDK
android-27/android.jar, build-tools 34.0.0, JDK 17, Java 8 source/target.
Compile all Java in src/org/ooonana/launcher (including pure Java EXIF
and scratch helpers); link res/ and AndroidManifest.xml. No Gradle, NDK,
external dependencies, hidden APIs, AOSP checkout or network in application.
DEX-only APK (no native libraries; ARMv7 runtime still requires device proof).
AAPT2 compile/link, javac -source 8 -target 8 -bootclasspath android.jar,
D8 --min-api 27 --lib android.jar, deterministic ZIP and zipalign per existing
Team 2 reviewed lane. Require reviewed SDK/JDK tree lock and exact source SHA.
Record command exits, tool versions, input/source hashes, APK size, SHA-256,
repeatability evidence, zipalign check, DEX and actual aapt2 badging/xmltree.
No signature fabricated; use unsigned build candidate until separately
approved signing. Verify signed artifact with apksigner and record signer
digest before any Team 3 intake. No persistent keys or artifact upload.
Expected source/compiled permissions exactly empty; min/target both 27.
One exported singleTask .HomeActivity, MAIN/HOME/DEFAULT and MAIN/LAUNCHER
filters; no shared UID, services, receivers, providers, instrumentation,
native libraries or privileged grants. allowBackup=false and software Canvas.
No force default, original APK replacement, or migration of stock data.
Team 2 owns lane registration and dispatch. Separate HQ authorization and
free quota confirmation required; not part of the original 70-minute budget.

## Final functional delta

Reader Hub: verified Team 7 manifest at 95a4354385f74dddcccecd06d7ca7026e9578dcd
declares org.ooonana.readerhub/.MainActivity, explicit
org.ooonana.readerhub.action.SHOW_RECENTS and MAIN/LAUNCHER. Query action
support on worker; launch exact component without URI, extras or grant flags,
fall back to MAIN/LAUNCHER on unsupported action/launch failure. No duplicate
library. Per Team 7 latest request, no automatic retirement of remaining
legacy metadata or grants; earlier draft cleanup cannot be undone if already
executed. Owner may reselect books in Hub; no cross-app migration.

Wallpaper: JPEG APP1, PNG eXIf, WebP EXIF read from bounded private scratch.
Parse TIFF byte order, offsets, tag type/count and 1–8 orientation; malformed
or absent metadata defaults to identity. Metadata segment <=64 KiB; source
<=12 MiB and <=64 Mi pixels, each dimension <=16384. Decode <=524288 pixels
and check allocation <=2 MiB. Normalize mirrored/rotated image before atomic
JPEG commit. Center crop/fit keep aspect ratio with clipped Canvas drawing,
no full-viewport bitmap. Fit uses chosen plain/gray backdrop. Grayscale
filter and opaque controls. JPEG re-encoding is lossy and transparency
is not preserved. Existing stored JPEGs imported by older draft do not have
their original EXIF; reselect original image to normalize them.
Peak explicit bitmap allocations: displayed previous image <=2 MiB plus
decoded <=2 MiB and transformed <=2 MiB; codec scratch, allocator overhead,
old view references and GC are NOT bounded by this arithmetic. Measure actual
PSS and peak; <=25 MiB steady target remains unmeasured.
Scratch cleanup before load/import/remove under one process-wide lock;
normal import deletes its temporary file in finally, process death leaves
only private scratch to be removed at next operation. AtomicFile retains old
image on failed precommit encoding. Cancellation checks before I/O, copy,
orientation and commit; interruption or invalid generation prevents later
publication. A commit already in progress may finish just before cancellation;
reload committed state on resume. Provider blocking reads cannot be guaranteed
to stop instantly. No polling.

Fallback: Android ACTION_HOME_SETTINGS normal user choice, Android settings
if unavailable, alternate discovered enabled exported system HOME candidates
can be opened once with explicit HOME intent without changing defaults.
Android resolver and Settings fallback/boot activities are excluded from this
one-shot list; they are not ordinary alternative launchers.
Candidate identity is runtime discovery, not assertion it is Launcher3Go.
Verify exact original APK manifest/signature and chooser behavior on approved
image; original package/workspace must be retained. No privileged operations.

Design: Team 4 provisional open-book mark, 1dp outlines/4dp corners,
64dp targets/8dp spacing, opaque black/white text, static grayscale wallpaper,
monogram icon size, explicit Pin/Unpin, strong press/focus outlines, no
button state elevation animation or scrollbar fade. Native system transitions
outside app control. No expansion to global SystemUI/navigation.

## Tests and runtime gates

Existing common registration unchanged. Java fixtures cover all 8 orientation
matrices and both endian orders, JPEG/PNG/WebP container metadata, malformed
offset, fit/crop geometry, stale/stopped/destroyed callbacks, token/interrupt
cancellation and scratch isolation. Python validates permission/component and
resource/source boundaries. Fixtures are not Android instrumentation and
cannot validate actual decoder, grant enforcement or atomic-file crash behavior.
After HQ authorizes compilation and signed intake, test real missing Hub,
SHOW_RECENTS and MAIN fallback, default Home choice, alternate Home and
original workspace; rotate, stop, kill and resume during import; malformed,
oversize and revoked image; all orientation/fit/crop renders; actual
memory peak with previous wallpaper present. Team 8 measures steady PSS
<=25 MiB proposed, blank/custom wallpaper, Home/drawer, 100 transitions,
sleep/wake, median and peak separately. No hardware testing or merge now.
