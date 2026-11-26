# Phase 1 baseline dependency and offline package acceptance

HQ correction: issue #3 comment 7195216777, 2026-11-26. Phases 1–3 only. Issue #5 deferred to Phase 5; earlier feature suggestions are backlog, not active work. No changes to branding, localization, E Ink, Android or boot behavior. No local computer, external VM, paid provisioning, release or installation.

## Exact reference provenance

Upstream release v0.1.0 tag resolves directly to commit 3d22a5f2f200cfe7c35f076b2438802a4f86f727, tree 82e7c1dda5c6595c92699926170ea61f8784e355. Its commit message says the two currently published assets were built from that tree, and acknowledges the tag moved from e2a6a9d. Do not treat the mutable tag as a sufficient identity. Our main 557de93f404bec6b788cf4a4a58238478c3d0399, tree 417d1cedac22dff647fc049f6453f0749b2341c2, differs only in documentation, artwork, CI, PR scope and host test runner files: 937 identical blobs, 15 changed, 3 added, zero removed. No functional OS or installer source changes. This is Git tree evidence, not proof of binary reproducibility. Exact paths are in audit-baseline.cjs; both recursive trees reported truncated=false.

| Upstream asset | Bytes | SHA-256 (GitHub metadata) |
| --- | ---: | --- |
| einkbro-16.7.1-source.tar.gz | 14534339 | 255d8064c529f853308147d795495f099ef5624327b3eedc7e5e129ada8eb54e |
| linux-3.0.35-amazon-5.16.2.1.1.tar.gz | 119420718 | fa89453deb9947700cbebde2e840230e69969549be2116a0a72331ac5d2fe6c9 |
| Readom-aosp-sources.tar.xz | 28506024 | ec2c3d3e9a09b19dd0d8481d9c4727bd5c5133e1e3722a5027bbfbcafc14ca12 |
| readom-system-v0.1.0.img.zst | 190831781 | 497fc91910211839f83d1bff711ad05325fb6ad2778bcdd973feba58f054fc1f |
| Readom.sh | 7828380 | 20a7f7e86860ccdb35d05cadf9d7e15e8c3204e952bebff94c828e28401c8ac1 |
| rime-ice-da1fbe6-source.tar.gz | 16782935 | 6e6c0e8c00b969690dbc8b394b0a8f8cb0ed3ad348297ad631de1790c693eebb |
| SHA256SUMS | 171 | 655448f492bbebeb1b36c2e97447b6f91011a05373cdd2ab39dd27f62f65c666 |
| sources.json | 13742 | 2535bef791abbae5e7f469dd3a50d4d2a5161ff703043e5372b95d6e32f9f874 |
| SOURCES.md | 5517 | 29942510a9170356262806301f83d96eb6dc4ec8f39bcae5aa14412ad97acb13 |

The release entry and compressed payload together are 198,660,161 bytes (excluding checksum and source materials). Preserve both filenames and exact bytes. Team 3 run [45840035255](https://github.com/Ooonana/ooonana-kindle/actions/runs/45840035255) passed reference download/hash checks and reported raw image 536870912 bytes, SHA-256 968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a, Android 8.1.0, SDK 27, user. Scratch edit experiment passed but explicitly marked installable=false; not an accepted candidate. Team 1 did not download the binaries again; GitHub connector direct text fetch of SHA256SUMS and sources.json returned 404, so their content and source archive bytes remain unverified by Team 1. Release metadata alone is not byte verification.

## Dependency closure and build boundaries

| Component | Exact pin / source | Status and next action |
| --- | --- | --- |
| Kernel | source-lock.json kernel.member_sha256 fa89453d…; release asset linux-3.0.35-amazon-5.16.2.1.1.tar.gz | Asset metadata equals pinned inner Amazon archive; avoid downloading entire outer bundle. Verify actual bytes in Team 2 job. |
| Compiler | source-lock cross_compiler.revision 0390252b6bcc6217966ade31d07f8b12f6f78f89; archive SHA c6e5c7a8… | Exact archive bytes not yet obtained. Mirror Git tree is not equivalent to archive hash. Do not loosen lock. |
| Static utilities | musl 1.2.5 a9a118bb… and zstd 1.5.6 8c29e06c…; ARM GCC/readelf | zstd fetch checked in existing host tests; musl and ARM compiler not independently built. tools/build-test-libc.sh, installer/build_unpack.py. |
| AOSP | android-8.1.0_r81 manifest commit d4ab87d25f7aa942e79e4f06b229df1f10a6aceb, resolved manifest SHA 3f0a7bca… | Team 2 static profile fixture passed; full checkout/build unproven. Native x86 may avoid ARM VM QEMU workaround; no unreviewed tool substitution. |
| APK/font inputs | device/amazon/pw3/apps/prebuilts.json: EinkBro 16.7.1 4bf5a724…, SystemWebView 128.0.6613.88 19a2cdf1…, NotoEmoji de6c1883… | Exact upstream binaries reused intact in reference lane; separately verify build input bytes for full build. WebView retrieved as base64 from pinned revision; hash decoded bytes. |
| Entry packaging | boot/build_entry.py, boot/build_module.py, boot/build_launcher.py | Requires kernel/module ABI, public initramfs, system export, ARM musl and readelf, manifest, empty data template, screens, pinned CA and zstd. VM hostname guards need reviewed cloud adaptation, not forged receipts. |
| Offline reference | original Readom.sh and original compressed payload | No compiler, signing key, AOSP sync or image rewrite needed to repackage byte-identical files together. Retain source offer and corresponding source links/license obligations; no claim original author signed the package with our keys. |

## Offline path and safety review

- installer/install/install.c L1342–1408 selects exact-size local documents payload first, then download directory; only invokes download if neither matches. Wrong name/size can trigger network fallback, not a guaranteed offline refusal. An exact-length corrupt payload is rejected by unpacker and may be deleted. Preserve a verified external copy. installer/unpack/unpack.c L77–123 hashes the compressed input; L327–328 verifies output SHA; L350–364 opens output after precheck (review exact ordering before modifying). Do not rename or recompress payload for this phase.
- boot/build_launcher.py L231–303 binds manifest schema 4, raw system path/size/hash, data size, template hash, CA/zstd, screen hash, payload name/compressed hash, boot image hash and build incremental. boot/build_entry.py L211–242 binds system hash, init and cmdline, kernel and public initramfs. Any scratch image change breaks original pairing; re-compression changes compressed digest even if raw bytes equal. No bypass of verification or fabricated export receipt.
- docs/install.en.md L42–59 documents PW3 5.16.2.1.1, jailbreak, battery above 40% or charger, at least 2.6 GB free, exact offline filename, and post-install deletion of compressed payload. The earlier offline hardware run was 2026-10-19 on an earlier build, not evidence that our repack has booted. No physical execution authorized. Baseline storage risk remains: see fragmentation-regression-plan.md and security-backport-ledger.md. Separate release acceptance from a byte-identical research bundle.
- Preserve stock root read-only guards, FAT cross-link refusal, data image state, system hash, SELinux and authenticated ADB. No recovery/repair procedure that deletes user data. Unknown battery or FAT mapping can proceed in baseline; disclose rather than silently fix under current scope.

## Actual verification and cross-team handoff

Historical Team 1 run [45840157267](https://github.com/Ooonana/ooonana-kindle/actions/runs/45840157267): 52 passed, 0 failed, 21 skipped; installer 171/171, FAT 17/17. Team 2 [45840284646](https://github.com/Ooonana/ooonana-kindle/actions/runs/45840284646): static manifest profile and five negative cases passed; bootstrap 3/580 projects, build_verified=false. Team 3 run above: five negative verifier fixtures passed, exact reference hashes/geometry and scratch experiment passed. No independent compiled kernel/unpacker confirmed in these runs.

New nonfunctional audit-baseline.cjs performs fail-closed checks on GitHub metadata snapshots. Actual live connector inputs were passed through the same JavaScript audit and nine negative fixtures: tag movement; asset digest; asset size; duplicate asset; draft release; truncated tree; functional delta; kernel pin; compiler pin. All rejected. Counts: 9 assets; 937 identical, 15 changed, 3 added, 0 removed paths. This is an executed metadata check, not Node CLI execution or physical/device test. To reproduce with authenticated GitHub CLI on an authorized standard runner or cloud environment, save the following GET responses under keys tag, release, up, baseline, lock in a JSON object (lock is decoded source-lock.json), then run node docs/ooonana/research/audit-baseline.cjs snapshots.json:

- GET /repos/hbyxabc/readom/git/ref/tags/v0.1.0
- GET /repos/hbyxabc/readom/releases/latest
- GET /repos/hbyxabc/readom/git/trees/82e7c1dda5c6595c92699926170ea61f8784e355?recursive=1
- GET /repos/Ooonana/ooonana-kindle/git/trees/417d1cedac22dff647fc049f6453f0749b2341c2?recursive=1
- GET /repos/Ooonana/ooonana-kindle/contents/source-lock.json?ref=557de93f404bec6b788cf4a4a58238478c3d0399 (decode content)

No secrets in snapshots or committed script. Script deliberately fails if upstream tag or assets change; review rather than automatically updating pins. It does not verify release contents, signature, Git object hashes, or semantic differences. It assumes the exact recorded tree SHAs; no network calls inside script.

Team 3: prefer byte-for-byte upstream bundle, with explicit upstream provenance, raw/compressed SHA, original names, license/source offer, offline path test evidence, and no modified image. Package acceptance is separate from hardware approval. Team 2: prioritize exact release kernel source member, compiler archive provenance, standalone ARM unpacker/kernel; keep manual gates closed until HQ quota confirmation. No feature work; full AOSP remains long-term.
