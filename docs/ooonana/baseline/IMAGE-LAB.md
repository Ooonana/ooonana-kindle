<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Image-derived development, $0 path (HQ issue 3)

The original release pair is a separate immutable reference; the full pinned source build remains the long-term goal. Use standard GitHub-hosted Linux, no external VM, credentials or paid service. Existing test runner observed 13 GiB free, sufficient for the bounded ~1.3 GiB scratch experiment (plus checkout). Do not upload binary artifacts, cache images or provision resources without HQ budget confirmation. The reference lab runs once in the existing PR CI job on this branch, with a four-minute cap; disable the temporary step before merge. It downloads only the public upstream files, checks independently pinned SHA-256 and byte sizes, decompresses at most 1 GiB, verifies ext4 geometry and read-only fsck, records build properties and directory inventory, and writes a marker into a disposable copy using debugfs. Read back marker, run fsck, verify unchanged source and changed scratch hash. No package or device testing; marker is NOT a production file (no SELinux metadata set). This proves only host-side editing, not component replacement or Android boot. No binary output is retained.

## Component feasibility and release blockers

| Component | Source/evidence | Approach and risk |
|---|---|---|
| Standalone apps | device/amazon/pw3/apps/EinkBro/Android.mk and apps/prebuilts.json | EinkBro is PRESIGNED, so independent builds or vendor updates are possible; changed signing cert requires fresh install or compatible signing identity. Test API 27/ARMv7, zipalignment, package name, and dexopt. First test as a normal data APK on hardware only with HQ approval. |
| Static assets/config | device/amazon/pw3/fonts/fonts.xml; overlay; root image | Edit a copy with explicit allowlist, preserve uid/gid/mode, SELinux xattrs and capabilities; no live mounting or execution of image content. Check file-level before/after inventory and free ext4 blocks. |
| Browser/WebView | device/amazon/pw3/apps/SystemWebView/Android.mk | Signed with DEFAULT_SYSTEM_DEV_CERTIFICATE, includes page-aligned ARM JNI; needs matching platform identity, ABI and WebView provider verification. Do not replace casually. |
| System launcher/privileged apps | device/amazon/pw3/pw3.mk and sepolicy; tools/inspect-system-image.py | Platform signing and privapp permissions are essential; original private signing keys unavailable. APK resource editing invalidates signatures. Rebuild using project-owned keys and compatible shared UID strategy or use an independent data APK; never disable signature/SELinux enforcement. |
| Framework/ART | tools/export-aosp-images.py, patches/projects.txt | Framework and boot ART files linked; odex/vdex/oat dependencies, boot image hash, APK signatures and SELinux. A module-only build needs actual pinned AOSP build graph. No unsupported patching of boot artifacts. |
| Kernel/boot | tools/build-kernel.sh, boot/build_entry.py, boot/build_launcher.py | Reuse original kernel/initramfs only for unchanged ABI, after audited extraction and verification; kernel modules must match exactly. Team 2's pinned kernel/unpacker trial first. |

## Why the edited image is not installable

boot/build_launcher.py installer_inputs checks raw size/hash against pw3-preinit.conf, binds compressed and raw hashes in release.h, embeds data template, ART boot hash, build incremental, pinned CA and installer screens. It compiles a static ARM helper and base64-encodes it in Readom.sh; the shell validates helper SHA-256 before executing. boot/build_entry.py checks matching modules and constructs the boot initramfs. installer/install/install.c checks payload/system digests and existing data format; preinit verifies storage. A changed image must be paired with a newly built launcher, not with upstream Readom.sh. Do not hex-patch the helper, bypass hash/compatibility checks, extract private signing keys or ship a stale launcher. Upstream public release lacks full intermediate kernel/export/entry receipts; don't invent them.

Next zero-cost milestones: (1) reference byte/geometry/inventory pass, (2) controlled static asset edit with metadata preservation and full file diff, (3) independent normal APK build with pinned SDK/Gradle and dependency hashes (coordinate Team 1), (4) reconstruct verified public boot inputs or build matching kernel/ramdisk and regenerate installer via upstream code, (5) independent image-derived provenance schema separate from full-build verifier, license/source manifest and signing/SELinux checks, (6) HQ-approved hardware acceptance. No step authorizes installation. Upstream keys and source-derived release receipts are not available from the public pair alone.

## Roadmap correction

The lab passed in [run 45840035255](https://github.com/Ooonana/ooonana-kindle/actions/runs/45840035255); the original raw hash was 968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a, and scratch hash was e1e2976492138ce35aedeb9dc5d6794ee7241de1418be20561b51fbfff8d4566. Both scratch files were removed. All component modification proposals above are deferred until baseline acceptance and later roadmap phases. The next task is unchanged reference packaging only; see OFFLINE-PACKAGE.md.

Final review: the automatic reference download and scratch edit are no longer part of routine CI. Keep this historical lab as non-installable research only; no functional work authorized.
