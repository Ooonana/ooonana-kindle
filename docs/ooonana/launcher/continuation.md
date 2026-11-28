<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Phase 6A continuation — historical second revision

Superseded by compilation-contract.md. Earlier automatic legacy retirement has been removed; remaining records and grants are preserved.

## Baseline evidence

Initial commit ac1af9d788ef1fdc2836e14f7833a7cd2179b46d, GitHub Actions
run 46114397758, job 140884839195, attempt 1, success. Actual host log:
"ok    ooonana-launcher     OK" and "54 passed, 0 failed, 21 not run here".
Host tests, Team 3 synthetic baseline, REUSE and PR scope steps succeeded.
No Android compilation, installation or device test. This result applies
only to the initial commit, not subsequent source.

## One canonical library

Team 7 issue 20 and draft PR 25 define org.ooonana.readerhub/.MainActivity.
Read the actual manifest at 60a7f982736bb9059cc235840380986339ca01e9:
exported MAIN/LAUNCHER activity, min/target 27. Launcher resolves its exact
component from discovered launcher activities and sends normal explicit
MAIN/LAUNCHER with no extras. Missing Hub is a visible unavailable state.
No shared URI list, document title, provider, broad storage or usage access.
Removed independent book picker and external reader dispatch; type/extension
validation and chooser belong to Team 7. At this historical revision, old pre-release stored book entries
and associated read grants are removed by the worker, not transferred; reselect
books in the Hub. Existing stock documents and Launcher3Go remain untouched.

## Asynchronous catalogue and lifecycle

One executor per activity; package manager enumeration, labels, Home handlers,
Settings resolution and legacy URI grant cleanup run on the worker. Resume
refreshes; stop invalidates catalogue generation and requests cancellation.
Publication checks generation, active and destroyed on main thread. Search
input is retained when catalogue arrives. Failures show retry, no polling.
Generated initial glyphs avoid package drawable allocation/IPC entirely; glyph
size remains adjustable (32–64dp), labels and explicit Pin/Unpin have accessible
descriptions. No actual app icon artwork in this revision; intentional memory
tradeoff pending usability and budget review. App catalog still stores labels
and component strings in memory; very large installed-app populations require
measurement. No promise that provider or binder calls honor interruption
immediately; stale results cannot update destroyed UI.

## Custom launcher-local wallpaper

User selects ACTION_OPEN_DOCUMENT image (JPEG/PNG/WebP), transient read grant
only. Reject non-content/foreign path syntax, fragments, user-info and malformed
URI; check DocumentsContract.isDocumentUri and actual read permission on worker.
Strict MIME allowlist and decoder-reported MIME match; unknown formats rejected.
Read at most 12 MiB to private scratch (16 KiB buffer), check bounds before decode:
maximum dimension 16384, source pixels 64 Mi, power-of-two sample until ceil
width*height <= 524288. Request RGB565, validate actual decoded dimensions and
allocation <= 2 MiB (4 bytes/pixel). Actual codec scratch allocation is not
proven bounded by bitmap allocation; OOM is handled best-effort. AtomicFile
replaces previous private JPEG only after successful decode and encode; failed
imports preserve old image. No source grant persisted or file URI exported.
Read private file off UI thread with same bounds; remove explicitly. Render
grayscale on Home with opaque text/control surfaces, no image on other screens.
No continuous animation, wallpaper service, or system wallpaper permission.
Image is stretched to fill; EXIF orientation, crop/fit, alpha and process-death
scratch cleanup are not yet implemented. Rotation/destruction cancels work
best-effort; an already committed image is available on next load. Android
codec, SAF provider and memory behavior remain unverified on target.

## UI and fallback

Team 4 provisional three-ring open-book mark adapted from
docs/ooonana/branding/art/icon.svg at 35ef931921bba165b66a45c53bc09b12f83162c9;
not final visual approval. 1dp outline, 4dp corners, 64dp buttons, 8dp spacing,
strong keyboard focus/press outline, explicit favorite controls, opaque text.
Original artwork untouched. Settings exposes discovered alternate system HOME
components and only offers ACTION_HOME_SETTINGS when resolved. No forced
default, direct privileged launcher launch, or workspace mutation. Discovery
is not proof that any listed system HOME is Launcher3Go: exact package,
signature, manifest filters and fallback behavior must be checked in the
candidate APK/image. Existing Launcher3Go patches 0002/0012/0015 and source lock
are the available evidence; applied AOSP checkout not fetched.

## SystemUI investigation (separate, no patch)

Reference source already includes 0017 one-pull Quick Settings, 0022 no
automatic navigation dim, 0024 six icon-only recents cards with no older
tasks, 0060 explicit 56dp dismiss buttons only for dismissible notifications,
0059/0063/0065 outlines and white surfaces, 0061/0064 higher contrast text.
0057 attempted distance/velocity adjustments; 0060 supersedes swipe dismissal
because historic measurements were unreliable. Do not reintroduce swipes or
duplicate these features. Candidate improvements: paged older tasks (without
previews), navigation bar size from 48dp to 56dp (resource/boot image and ART
rebuild implications), notification shade page navigation, preserve non-clearable
notifications and accessibility focus. Review with Teams 1/3/5 and compare
existing physical behavior first. No overlay, accessibility service, hidden
API, notification listener or framework modification in this PR.

## Test and acceptance gates

Existing common registry unchanged. Host Java fixtures cover generation,
URI syntax, MIME mismatches, sample boundaries, post-decode allocation and byte
limits; Python source checks cover permission allowlist and worker/storage
boundaries. Fixtures cannot prove actual grant enforcement, codec behavior or
Android rendering. Team 8 coordination in issue 21: proposed steady launcher
PSS <=25 MiB, not measured; measure Home/drawer, with/without wallpaper, cold/
warm starts and peak import separately, after 100 launches and sleep/wake.
Use median and p95 with device identity and actual PSS; no active measurements
before authorized campaign. Team 2 SDK compilation and Team 3 signed intake
remain gated. Validate missing/revoked URI, MIME spoof, oversized image,
rotation during import and query, process death, focus/contrast, alternate
HOME choice and original workspace preservation on approved device.
No manual builds, artifacts, signing, physical testing or merge.
