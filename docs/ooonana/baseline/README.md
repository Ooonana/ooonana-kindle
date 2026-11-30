<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Phase 3 — PW3 baseline (experimental, NOT INSTALLATION APPROVAL)

> **HQ checkpoint, 2026-11-30:** This is preserved reference-derived baseline evidence. Later reference control and Alpha 001 packaging passed in [46116902963](https://github.com/Ooonana/ooonana-kindle/actions/runs/46116902963) and [46117325045](https://github.com/Ooonana/ooonana-kindle/actions/runs/46117325045). Neither establishes a full Ooonana source build, installable release or hardware acceptance. Native kernel/platform evidence remains pending. See [current HQ status](../STATUS.md).

2026-11-26. Team 3 owns verification, not build orchestration. No functional OS code changed.

## Provenance and results

- Upstream tag v0.1.0: `3d22a5f2f200cfe7c35f076b2438802a4f86f727`.
- Imported upstream main: `1ff87b990ee4fbd4f5606364b552996f0c27d910`, five commits after the tag. The upstream comparison shows only documentation, CI and test changes. Private main adds only cloud-diagnostics.yml at `557de93f404bec6b788cf4a4a58238478c3d0399`.
- Private repo confirmed private. Existing host test run [45836504738](https://github.com/Ooonana/ooonana-kindle/actions/runs/45836504738), job 139966818162: 52 passed, 0 failed, 21 not run, REUSE 3.3 compliant. Installer: 171/171; FAT checks: 17/17. This is evidence for the starting commit, NOT a fresh baseline-branch run.
- Skipped: runtime/service/zygote, data image, kernel export, PMIC, handoff, unpack, and other build/fixture-dependent checks. No new OS compiled, no image downloaded, no device touched. No release published.
- [Upstream release](https://github.com/hbyxabc/readom/releases/tag/v0.1.0) asset metadata pins the two offline files; see reference mode below. Metadata is not an independent hash of downloaded bytes.
- Upstream reports first offline install ~18 minutes (earlier build) and clean v0.1.0 online install ~15 minutes, Android first boot ~3 minutes; not Team 3 measurements.

## Inputs

Use the imported commit and the unmodified `source-lock.json` (git blob aa504b93f3c7114d92c113c355306793db0f433e). AOSP android-8.1.0_r81 manifest commit d4ab87d25f7aa942e79e4f06b229df1f10a6aceb and resolved manifest SHA-256 3f0a7bcaf80fa73969bf8450aea6a3fb87719a78f6e34857946a3aa354737bba. Amazon kernel 3.0.35, firmware 5.16.2.1.1, imx60_wario_defconfig, archive member SHA-256 fa89453deb9947700cbebde2e840230e69969549be2116a0a72331ac5d2fe6c9. AOSP ARM GCC 4.9 revision 0390252b6bcc6217966ade31d07f8b12f6f78f89, archive SHA-256 c6e5c7a8eb4ce4e7c13a2051f314fac57d1afc76b0d9179ddd244ea2560fe55d. Installer zstd 1.5.6 and CA bundle 2026-09-25 are in the lock. Go 1.10.8 and Java 8 Jack are pinned there too; native x86 Linux adaptation must record exact tool versions and deviations. App source and binary inputs: device/amazon/pw3/apps/{sources,prebuilts}.json, tools/fetch-prebuilts.py. No arbitrary latest downloads.

The original VM is Ubuntu 22.04 arm64, 6 CPUs, 12 GiB RAM, 160 GiB disk (config/build-vm.template.yaml). It uses x86 tools through emulation, with host-specific guards and hardcoded mount paths. Team 2 owns any changes required for native cloud Linux. Source lock includes historical observations, not guarantees for our rebuilt image.

## Handoff / verification contract

Team 2 provides separate directories with upstream schemas intact:
1. Kernel: tools/build-kernel.sh android-core, PW3 model; uImage, zImage, modules.tar.gz, kernel.release, kernel.config, Module.symvers, System.map, module-relocations.json, build-result.json. Source lock and applied patch hashes must match the checkout.
2. AOSP: tools/sync-aosp.sh, tools/prepare-aosp-device.sh, tools/prepare-kernel-hardware.sh, tools/run-aosp-build-job.sh (never call underlying build directly for export). Release uses pw3-user and clean staging, release signing keys owned by project, NOT upstream secret keys or AOSP test keys. Export via tools/export-aosp-images.py: system.img (sparse), system.raw.img (ext4, 512 MiB), ramdisk.img, build-result.json, component-manifest.json, build-verification.json. Keep full job log and receipt, source manifest, toolchain inventory. Do not send private signing keys, device files or credentials as artifacts.
3. Payload: installer/build_payload.py --export EXPORT --data-format 1 --version VERSION --output PAYLOAD; schema 4, zstd system and seed data (1792 MiB raw). Render screens using installer/screens/render_screens.py with matching payload size; use pinned CA/zstd. boot/build_entry.py binds export, kernel, installer, screens and PW3 profile. Preserve `--system-path android/system.img --data android/data.img:1879048192 --name Readom.sh --title Readom`. Supply a syntactically valid HTTPS private project asset directory to required --release-url, without credentials. Offline is the supported Team 3 path; private GitHub downloads are not anonymously accessible. Do not embed tokens or point rebuilt artifacts at upstream release servers. Keep entry and launcher receipts and cache audit.
4. Build verification: run upstream host suite (same command as .github/workflows/tests.yml), then provide prerequisites for skipped kernel, AOSP and QEMU tests. Run tools/inspect-system-image.py on raw image in isolated Linux, tools/preinit-pack/pack.py verification, tools/verify-tree-matches-series.py, kernel relocation checks and tools/collect-copyleft-sources.py. Record each test's PASS/FAIL/SKIP and reason. A skipped required check is not acceptance. Keep sources and license materials with private artifacts.

From repository root, after the artifact directories exist:
```sh
python3 docs/ooonana/baseline/verify.py reference DIRECTORY
python3 docs/ooonana/baseline/verify.py candidate --kernel KERNEL --export EXPORT --payload PAYLOAD --entry ENTRY
```
Reference requires exact upstream filenames. Candidate checks receipt chains and file hashes, kernel magic, raw ext4 header/size, compressed system and seed decompression, launcher receipt and boot artifact bindings. It is an additional static check, NOT a replacement for upstream tests, actual filesystem inspection, signature checks, source provenance, installer negative tests or boot. Python 3 and zstd CLI required for candidate; no root, device or network. Exit nonzero is a rejection. Self-test: `python3 docs/ooonana/baseline/verify.py self-check` (synthetic integrity checks only). The synthetic self-check has passed in CI; the full source-built candidate verifier has not been exercised against real build outputs.

A candidate offline bundle consists of exact launcher and matching compressed system (seed data is embedded in launcher), plus receipts/checksums, source/license materials and instructions separately. Keep private, mark experimental; no release until HQ and hardware gates pass. Use private Actions artifacts, retention agreed with Team 2; never commit images to Git. Reference bytes and rebuilt bytes are separate tracks: upstream build docs explicitly state ext4 containers are not bit-reproducible, and project-owned signing keys differ from upstream. Compare file inventories and behavior, not blindly require equality of entire rebuilt images. Never claim upstream signing identity for our own build.

See HARDWARE.md for acceptance. Team 2 must integrate these scripts into its own workflows when ready; the only shared CI change in the final PR is a short synthetic verifier self-check. Full candidate verification requires Team 2's build job; no duplicate build workflow.

## HQ milestone 01 update

The baseline PR host job [45837997930](https://github.com/Ooonana/ooonana-kindle/actions/runs/45837997930) completed: 52 passed, 0 failed, 21 skipped, installer 171/171 and FAT 17/17, REUSE compliant. The previous text describing the verifier as unexecuted is historical. The subsequent CI ran the synthetic self-check and a bounded reference image lab; results are recorded below. See IMAGE-LAB.md.

Candidate verification defaults to the strict production gate (clean user); explicitly select --profile development for userdebug. Development static success is never production success. Team 2: in the same job, before deleting build directories, call verify.py candidate --profile development --kernel KERNEL --export EXPORT --payload PAYLOAD --entry ENTRY. Retain log, exact commit, profile, manifest, kernel/export/entry/launcher receipts, cache audit, hashes and test skip list; no full-image duplication or upload without HQ quota approval. Do not fabricate a complete AOSP receipt for an image-derived experiment. Production signing inspection remains separate. No long build, external VM, payment or paid service is authorized.

## HQ roadmap correction — unmodified baseline only

[Run 45840035255](https://github.com/Ooonana/ooonana-kindle/actions/runs/45840035255), job 139978957728, completed successfully: 52 suites passed, 0 failed, 21 skipped; 5 negative profile fixtures passed, upstream launcher and compressed image bytes independently matched pins, Android 8.1.0/API 27/user, raw ext4 536870912 bytes, SHA-256 968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a; read-only e2fsck and disposable marker readback succeeded. The modified scratch image was deleted. No functional changes authorized. The marker experiment is no longer run in CI. See OFFLINE-PACKAGE.md for reproducible packaging of the original pair, not a source-built candidate. No artifact upload pending HQ confirmation of remaining included storage; retain compact evidence only. The completed packager result is recorded below.

## Final Phase 3 review — 2026-11-26

[Package CI 45842075128](https://github.com/Ooonana/ooonana-kindle/actions/runs/45842075128), job 139986079865, commit 26651c091cd5c08c658149d0d0b26877cd0b38e0: host 52 passed, 0 failed, 21 skipped; installer 171/171, FAT 17/17, REUSE passed; reference bytes and verifier fixtures passed. Deterministic ZIP twice matched 198662244 bytes and SHA-256 6dee173f841b5542a023b65b7d211ffbcd27de7cefd228a8594c829de7141077. Embedded helper 5791372 bytes SHA-256 8a1b057dbd3450a28bf75ecd5c811246ba08c85a91cefab198cd8afe23a665a6, static ARM ELF32 LE, expected payload digests present. All five ZIP members verified and two negative package fixtures rejected. No persisted artifact (API returned none).

[Team 2 CI 45842181247](https://github.com/Ooonana/ooonana-kindle/actions/runs/45842181247), job 139986446354: ARM_UNPACKER_SOURCE_BUILD_PASS, 13/13, ARM QEMU reference unpack and read-only ext4 check passed, raw SHA-256 identical to Team 3. The separately compiled unpacker was NOT substituted into Readom.sh. No independently compiled kernel or full OS proven.

Final PR removes the automatic 199 MB reference download/packaging step; retains one short synthetic self-check in existing host CI, no new jobs or storage. A single ordinary CI run may trigger from this final commit; no manual reruns or binary downloads. See OFFLINE-PACKAGE.md for owner-approved one-shot artifact handoff and HARDWARE.md for hold points. Team 3 code/documentation is ready for HQ review subject to the final ordinary CI; not release or physical install approval. No features until HQ acceptance. No HQ README edits.
