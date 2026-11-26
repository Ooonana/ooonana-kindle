<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Unmodified offline package — Phase 3

HQ roadmap correction: no functional changes (including branding, localization or E Ink). The input is the original Readom v0.1.0 release, tag commit 3d22a5f2f200cfe7c35f076b2438802a4f86f727. We reproduce the transport archive, not the OS binaries. Upstream release assets are publicly retrievable; our repository and results remain private.

## Reproducible assembly (standard Linux runner only)

Use the reference step in the existing host CI on this branch; no additional worker or cache. It downloads the two pinned original files into temporary scratch, verifies exact hashes and invokes reference_package.py. That script decompresses only for hash/geometry verification, checks the original helper base64 SHA-256 against its shell header, checks static ARM ELF32 header and presence of expected compressed/raw digests and payload filename in the helper, and parses shell syntax without executing it. Digest presence is corroboration, not a proof of all helper control flow; exact upstream asset identity is the primary binding. The previous CI already ran read-only e2fsck on the identical raw bytes.

Build two deterministic ZIP_STORED archives with fixed timestamp and permissions, verify their exact member names and read back each member hash, compare ZIP hashes, reject a tampered launcher and incomplete ZIP. The ZIP contains documents/Readom.sh, documents/readom-system-v0.1.0.img.zst, SHA256SUMS, PROVENANCE.json and README.txt. No executable or payload bytes are changed. The build is a reference-derived offline package, not AOSP compilation or a regenerated launcher. Original installer online fallback remains unchanged; both files present on the device permit the upstream offline path. No device installation is authorized.

The CI step intentionally deletes scratch on exit; no binary upload or persistent archive until HQ confirms remaining free artifact storage. Archive should be about 199 MB; record actual bytes and hash from CI. The public upstream pair remains retrievable without GitHub private credentials. A later approved private artifact can contain the exact ZIP; include upstream corresponding source/license assets or required offers and links per upstream release requirements before any redistribution. No claim of upstream key possession or source-built provenance. No stable release.

The prior successful run 45840035255 independently verified original bytes and raw SHA-256 968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a (512 MiB), read-only e2fsck, Android 8.1.0 API 27 user. Its disposable modified image was discarded and is not used. Fresh archive test status is pending until a run result is inspected. See HARDWARE.md for separately authorized hardware acceptance; safety concerns in Team 1 audit remain open.

Team 2 can reuse the exact upstream pair for reference packaging, not invent kernel/export/entry receipts or recompress it. Any future independently compiled kernel/unpacker or changed launcher must be reported separately; use the original package as the comparison control. Full AOSP remains the long-term target.
