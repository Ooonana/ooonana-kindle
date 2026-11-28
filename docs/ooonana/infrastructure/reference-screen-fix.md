<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Reference control screen overflow correction

Frozen source 0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba, failed run 46034324605 job 140625777685: independent static ARM unpacker compiled SHA 292975d53275985a634424379a7d1ff44d78a94b6d78eee65ac63422feadad05; reference system and data ext4 checks passed. Renderer rejected readom-system-phase4-0f38b4678ad2-control.img.zst. 3:30.84 timed command, CPU 23%, max RSS 193216 KiB, peak sampled disk delta 3755172 KiB. No launcher compile, generated payload QEMU, final package SHA, control marker or upload.

Correction: preserve exact original version algorithm, name, manifest, offline documents lookup and ELF/ZIP bindings. Break only the exact filename token if it cannot fit, at its existing separators; do not add characters, abbreviate, reduce font sizes or relax width/height. Other Latin tokens and CJK punctuation retain existing wrapping. Bind screen receipt to exact payload name and manifest bytes as well as size and bitmap hash; log font hashes in launcher provenance. The existing BOOT screen uses no filename and is unchanged by this scope.

Regression uses the actual renderer and source-pinned AOSP Noto Sans CJK SC and Roboto regular/medium from the resolved AOSP revisions. No full image download. Source font equality to released image bytes still needs verification in a later authorized run. Synthetic manifest metadata only; no bootable system, launcher, ZIP, physical test or release produced. No manual retry or Alpha authorized. Separate Phase 5 kernel lane unchanged.
