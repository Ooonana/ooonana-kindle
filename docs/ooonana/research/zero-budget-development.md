# Zero-budget lightweight development strategy

> **HQ checkpoint, 2026-11-30:** The isolated unpacker/reference and seven SDK compilation lanes have actual accepted results. Historical suggested kernel trial caps and the private-repository assumption below are not current authorization or visibility. Repository is public as observed; owner controls visibility. 42 internal planning minutes remain, zero reserved, actual billing unverified. Current scope is read-only R0/R1–R4 planning with explicit provenance blockers, no acquisition, extraction, compilation, CI or dispatch. See [current HQ status](../STATUS.md).

HQ milestone: https://github.com/Ooonana/ooonana-kindle/issues/3

Source baseline: 557de93f404bec6b788cf4a4a58238478c3d0399; reviewed via team/source-audit at 164b10613d8eb85d671af85621c1145e158e1596. Date: 2026-11-26. Static research, no new compilation or physical testing. Paths below refer to baseline unless specified.

## Decision

Keep private GitHub repository, use only included standard Linux Actions capacity, no payment methods, paid or external cloud workers, student benefits or public mirrors. Owner must confirm remaining included quota and hard spending controls before any discretionary runner execution. Do not assume free storage for caches/artifacts or unlimited minutes. Existing PR workflow triggers on every PR update, including docs-only commits; Team 2/HQ should coordinate event filters and manual gates before frequent pushes. This report does not introduce or dispatch a workflow. No release, device installation or main merge is authorized.

Measured runner evidence: [diagnostic run 45836504770](https://github.com/Ooonana/ooonana-kindle/actions/runs/45836504770), job 139966671298, 2 vCPU, 7.7 GiB RAM, 3 GiB swap, root ext4 72G total/60G used/13G available (df human-readable). No extrapolation to future runners. [Team 1 run 45838043450](https://github.com/Ooonana/ooonana-kindle/actions/runs/45838043450), job 139972019033, passed 52 suites, 0 failed, 21 unavailable; REUSE and PR scope passed. This is historical evidence, not a test of this new commit. Full Oreo build has not been demonstrated in this envelope.

## Lightweight lanes (ranked)

| Lane | Source and tool requirements | Feasibility / artifact |
| --- | --- | --- |
| L0 static / host | tools/run-tests.py --list; Python, gcc/g++, pinned zstd; no Android checkout | Proven by above CI. C/C++ panel, luma, dither, mapping, installer, security policy contracts; short logs, no binary artifact needed. |
| L1 standalone ARM utilities | tools/build-test-libc.sh, installer/build_unpack.py; pinned musl 1.2.5, zstd 1.5.6, ARM compiler/readelf | Promising. Build static unpacker and test under qemu-arm-static; source and ELF receipts. Existing script assumes fixed VM paths, adapt paths explicitly with Team 2. |
| L2 kernel-only | tools/build-kernel.sh, config/android-core.config, config/models/pw3.config, patches/android-core/ | Bounded opt-in trial; exact Amazon archive member and AOSP GCC 4.9 pin; no AOSP sync; measure archive, unpacked tree, output and peak disk. Separate stock/Android configs and module ABI. |
| L3 host/diskless QEMU | tools/build-kernel-smoke.sh, tools/build-smoke-initramfs.sh, tools/run-kernel-smoke.sh, tools/build-loader-stage-kernel.sh; exact cross tools/QEMU | Test binder, seccomp, ASLR, network permissions, filecaps, process VM, boot handoff with synthetic fixtures. No actual Kindle PMIC/panel proof. Loader client requires owner-provided private fixture; skip if unavailable. |
| L4 small SDK app | Android SDK platform 27, pinned JDK/build tools, ARMv7 if native; SDK public API only | Build independent reading/settings prototype APK without AOSP; no platform signature, root, hidden API, privileged grant or direct HAL access. JVM/host tests first; install only after approval. No existing app Gradle project or SDK pin verified in this research. |
| L5 selected AOSP headers / resources | pinned projects from config/aosp-8.1.0_r81-resolved.xml, notably system/core for graphics headers; AOSP fonts for renderer | Run skipped buffer-format/gralloc-recover and artwork tests without full tree, if dependencies resolved. Source subset is a test fixture, not full image. |
| L6 reference image experiments | upstream release v0.1.0, verified compressed and raw hashes; e2fsprogs, zstd; tools/inspect-system-image.py | Team 3: inspect a disposable copy; compare filesystem metadata and per-file hashes. Candidate resource/standalone component experiments only; no fake source-built receipt. |
| L7 component AOSP build | exact AOSP make/Soong/Kati, headers, generated deps, Java 8/Jack, toolchains and target dependencies | Experimental; targeted make may still need global graph and large checkout. Probe dependency closure and disk before scheduling. |
| L8 full source build | entire pinned resolved manifest plus host and target tools, systemimage, signatures, export receipts | Long-term objective, not currently proven viable. No attempt until measured peak fits included capacity. |

Practical first experiment is L1 unpacker, not a full ROM. L0 is available now. Existing suite explicitly skips installer-unpack because qemu-arm-static and VM-compatible toolchain are absent; installer/install/test_install.py already runs host-side small-image tests (171/171), installer/install/test_fatcheck.py 17/17. Reuse existing tests rather than introduce a second harness. Once quota approved, example commands for targeted host jobs (not executed for this report):

    python3 tools/run-tests.py --list
    python3 tools/run-tests.py --cc gcc --cxx g++ --filter file-mapper
    python3 tools/run-tests.py --cc gcc --cxx g++ --filter fat-cross-link
    python3 tools/run-tests.py --cc gcc --cxx g++ --filter panel
    python3 tools/run-tests.py --cc gcc --cxx g++ --filter installer --zstd-archive "$RUNNER_TEMP/zstd.tar.gz"

The last filter can match multiple suites, so inspect skip list and require the intended target result, not just exit zero. Existing .github/workflows/tests.yml explicitly avoids installing qemu-user-static until VM-dependent unpacker path is adapted. No command is a promise of successful execution.

## Build and data budget

Team 2 owns executable workflow changes. Use one bounded manual job at a time, standard ubuntu-24.04, low parallelism (start -j2), no broad matrix. Suggested trial timeout 15 min for host/unpacker and 30 min for kernel only as initial caps, not runtime estimates. Reserve 3 GiB disk as an initial abort margin, measure df and du at each phase; check remaining quota before every trial. Reevaluate limits with observed results. Use disposable work paths, cleanup only explicitly identified runner directories; don't remove toolchains blindly. No runner cache by default. Upload small receipt/log only if quota confirmed; verify large outputs in same job and discard unless HQ explicitly approves retention. Do not stage build objects or binaries in Git history. A private release is not assumed to be unlimited storage.

Pinned inputs: source-lock.json kernel.member_sha256 (fa89453d…); cross_compiler.revision 0390252b6bcc6217966ade31d07f8b12f6f78f89, archive_sha256 c6e5c7a8…; test_libc musl 1.2.5; installer_zstd 1.5.6. Verify exact source and archive hash; a Git checkout of same revision is not necessarily byte-equivalent to a tar archive. If compiler archive unavailable, stop and document provenance; use alternate compiler only for explicitly labeled non-baseline tests. Original x86 compiler binaries ran through QEMU on ARM VM; standard x86 runner may run them directly, but check ELF, loader and ABI rather than assuming.

For selected source: parse resolved XML, select exact project/revision, fetch only necessary objects, apply only matching patch series, maintain manifest of included/omitted paths. Do not treat --depth or --filter=blob:none as guarantees of smaller working tree. Build system can traverse unrelated modules; dependency graph closure must be tested. Staged outputs reusable only with matching source, compiler, configs, build variant and signing identity. Cross-job artifacts cannot serve as unlimited workspace; each runner has separate disk and all dependencies must fit at the stage that consumes them. No unsupported third-party disk expansion.

## Team 3 reference-image development boundary

Read-only inspect before any change. tools/inspect-system-image.py L93–148 records SELinux labels, capabilities, hashes, signer and unchanged image check. Prefer SDK app or unprivileged resource prototype; modifying an existing ext4 image is possible in principle within 13 GiB but not validated here. Preserve ownership, modes, xattrs, SELinux contexts, hardlinks, sparse extents, file layout and ext4 compatibility; run read-only fsck and compare changed paths against allowlist. Use only synthetic data template, never someone's data.img. A new payload must be paired with regenerated entry, preinit config and all embedded hashes; boot/build_launcher.py L231–256 checks image/template/CA/zstd/screen consistency. Existing upstream signing private keys are unavailable. Do not substitute an APK sharing platform UID with a new signer, break APK signature checks, delete odex blindly, or disable storage verification. Framework resources and boot ART compatibility require special care. Team 3 should label results reference-image-derived, not rebuilt or production verified. Only full pinned source build with legitimate signing chain, receipts and tests can satisfy the long-term release objective.

## Handoff and acceptance

Team 2: first successful standalone unpacker and kernel with exact pinned inputs, compiler ID, SHA-256, ELF ABI, disk peak and measured runtime; no AOSP required for that milestone. Team 3: source-built vs reference-derived receipts distinct, run candidate verification in same job before deleting output. Team 1: use targeted host suite and QEMU to validate storage/security findings, document unsupported paths and skipped checks. HQ: decide quota and spending guard, approve physical install only after independent verification. No external VM, no paid dependencies, no repository publication.
