<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Unmodified offline package — Phase 3

> **HQ checkpoint, 2026-11-30:** The deterministic unchanged upstream archive and later reference-control packaging are accepted software evidence only. Historical artifact staging commands and private ZIP option below are not authorized; no retained Ooonana production release, upload, manual package run or physical installation is approved. The repository is currently public. See [current HQ status](../STATUS.md).

HQ roadmap correction: no functional changes (including branding, localization or E Ink). The input is the original Readom v0.1.0 release, tag commit 3d22a5f2f200cfe7c35f076b2438802a4f86f727. We reproduce the transport archive, not the OS binaries. Upstream release assets are publicly retrievable; our repository and results remain private.

## Reproducible assembly (standard Linux runner only)

The historical reference step in host CI (now removed from routine CI) used no additional worker or cache. It downloaded the two pinned original files into temporary scratch, verifies exact hashes and invokes reference_package.py. That script decompresses only for hash/geometry verification, checks the original helper base64 SHA-256 against its shell header, checks static ARM ELF32 header and presence of expected compressed/raw digests and payload filename in the helper, and parses shell syntax without executing it. Digest presence is corroboration, not a proof of all helper control flow; exact upstream asset identity is the primary binding. The previous CI already ran read-only e2fsck on the identical raw bytes.

Build two deterministic ZIP_STORED archives with fixed timestamp and permissions, verify their exact member names and read back each member hash, compare ZIP hashes, reject a tampered launcher and incomplete ZIP. The ZIP contains documents/Readom.sh, documents/readom-system-v0.1.0.img.zst, SHA256SUMS, PROVENANCE.json and README.txt. No executable or payload bytes are changed. The build is a reference-derived offline package, not AOSP compilation or a regenerated launcher. Original installer online fallback remains unchanged; both files present on the device permit the upstream offline path. No device installation is authorized.

The CI step intentionally deletes scratch on exit; no binary upload or persistent archive until HQ confirms remaining free artifact storage. Archive should be about 199 MB; record actual bytes and hash from CI. The public upstream pair remains retrievable without GitHub private credentials. A later approved private artifact can contain the exact ZIP; include upstream corresponding source/license assets or required offers and links per upstream release requirements before any redistribution. No claim of upstream key possession or source-built provenance. No stable release.

The prior successful run 45840035255 independently verified original bytes and raw SHA-256 968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a (512 MiB), read-only e2fsck, Android 8.1.0 API 27 user. Its disposable modified image was discarded and is not used. The subsequent archive test passed; exact evidence below. See HARDWARE.md for separately authorized hardware acceptance; safety concerns in Team 1 audit remain open.

Team 2 can reuse the exact upstream pair for reference packaging, not invent kernel/export/entry receipts or recompress it. Any future independently compiled kernel/unpacker or changed launcher must be reported separately; use the original package as the comparison control. Full AOSP remains the long-term target.

## Verified transport and delivery plan (HQ final review)

[CI 45842075128](https://github.com/Ooonana/ooonana-kindle/actions/runs/45842075128), job 139986079865, tested commit 26651c091cd5c08c658149d0d0b26877cd0b38e0. Result: 198662244 bytes, SHA-256 6dee173f841b5542a023b65b7d211ffbcd27de7cefd228a8594c829de7141077. Both independently assembled ZIPs matched; five members verified; two negative fixtures rejected. Embedded helper SHA-256 8a1b057dbd3450a28bf75ecd5c811246ba08c85a91cefab198cd8afe23a665a6 (5791372 bytes); static ARM ELF32 LE, payload digests present. Previous raw ext4 check remains applicable to identical raw hash. No artifact persisted; GitHub artifacts list empty. Do not claim there is a downloadable private ZIP today.

**Zero additional storage option:** HQ can retrieve the original two unchanged files directly from the pinned public upstream v0.1.0 release (not from this private repository). This is the same installation pair, not the transport ZIP. Verify the SHA-256 of each against verify.py before any authorized hardware work. No local-computer action by Team 3. Preserve a separate verified original pair as the installer deletes the payload on the Kindle after installation.

**Private ZIP option (not enabled):** after owner confirms included runner minutes, at least 200 MB plus overhead of available artifact storage and hard $0 controls, Team 2/HQ may review a single manually triggered standard ubuntu-24.04 job using the following existing commands in the checked-out private repository. Do not add a duplicate workflow, use external VM or automatically schedule. Use original upstream tag URLs; mismatch aborts, no update to pins. Set a four-minute packaging timeout, 2 GiB scratch minimum, no cache; only upload the first verified ZIP with a pinned reviewed upload action, compression-level 0, retention-days 1, no extra binary output. Ensure source/license and written offer obligations are satisfied before redistribution; include the upstream corresponding-source materials or an approved lawful source-delivery plan (links alone are not a compliance determination). If those materials would exceed confirmed storage, use the direct upstream option rather than spend money. Download from the private job artifact UI while retained and verify the inner ZIP's pinned hash; GitHub wraps artifacts in another ZIP. Do not create an automatic release or embed credentials. Delete temporary files at job exit; no upload before quota and owner approval. A second run is unnecessary until an actual download is requested.

```sh
# In the authorized runner, from repository root; no upload in this block.
set -euo pipefail
lab=$(mktemp -d "$RUNNER_TEMP/pw3-reference.XXXXXX")
trap 'rm -rf "$lab"' EXIT
for name in Readom.sh readom-system-v0.1.0.img.zst; do
  curl --fail --silent --show-error --location --connect-timeout 15 --max-time 90 --proto '=https' --proto-redir '=https' -o "$lab/$name" "https://github.com/hbyxabc/readom/releases/download/v0.1.0/$name"
done
python3 docs/ooonana/baseline/reference_package.py "$lab"
archive="$lab/Readom-v0.1.0-upstream-reference-offline.zip"
test "$(stat -c %s "$archive")" = 198662244
printf '%s  %s\n' 6dee173f841b5542a023b65b7d211ffbcd27de7cefd228a8594c829de7141077 "$archive" | sha256sum -c -
# If later approved, stage exactly this archive in the job's artifact directory
# before shell exit; upload in a reviewed next step, then clean staged copy.
```

The final PR removes the automatic download from tests.yml; only the lightweight verifier self-check remains. No packager code changed after its verified commit. The reference-derived package is accepted for host verification only. Physical acceptance and independently compiled kernel/installer/full AOSP remain distinct gates.
