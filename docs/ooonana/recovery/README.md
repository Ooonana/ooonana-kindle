<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Phase 8 recovery engineering (draft, not a device procedure)

Base: 0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba. Host-only, no physical acceptance, no new signing keys or private artifact publication.

## Source audit and reuse

- installer/install/install.c: read_state treats unrecognized schema as absent; missing data record with same-size image may be inferred compatible. data=writing permits template recreation; missing data may be recreated. Our advisory gate deliberately stops on ambiguous existing data or interrupted writes.
- install_system marks writing before output and replaces system.img in place, then marks ready; cleanup follows state durability. This is resumability, not retention of the old system. Preserve a separate original installer/payload pair because successful install removes the copied payload. hand_over requires durable state before allowing Android use of data.
- installer/install/fatcheck.c checks existing images about to be overwritten for crosslinks; unknown checks may continue upstream. Phase 8 planning instead refuses missing evidence. device/amazon/pw3/preinit/FileMapFormat.h defines 1024 extents; count 1025 is a refusal, not a reason to delete user data. No generic host FIEMAP output is accepted as equivalent to stock FAT mapping. Counts must come from a separately reviewed device-side collector; not yet implemented.
- boot/profiles/pw3-5.16.2.1.1.json pins machine 4091, stock kernel and function hashes. The back label DP75SDI alone does not identify PW3. Stock root read-only check remains in boot/launcher/helper.c. Neither firmware nor mapping can be proven from manually typed JSON.
- installer/build_payload.py builds schema 4; boot/build_launcher.py binds installer metadata and launcher receipt. Existing docs/ooonana/baseline/verify.py candidate command checks full build/export/payload/entry receipts, zstd/raw geometry and hashes. tools/cloud/reference-bindings.py handles original embedded helper bindings. Do not substitute Phase 8's lightweight transport check for these.
- Existing actual C fixtures: installer/install/test_install.py, test_fatcheck.py; installer/unpack/test_unpack.py; tools/preinit-pack/tests/test_file_mapper.c. Our fixtures cover stricter host advisory decisions and conceptual fault cuts, not these C paths.

Error routing: E101 wrong profile, E102 low power, E103 concurrent run, E104 USB, E201 transfer failure, E202 missing offline payload/no Wi-Fi, E203 TLS clock, E302 bad payload, E303 release mismatch, E304 data format, E401 capacity, E402 IO, E403 memory, E404 FAT crosslink. Do not override any check. For E302 retain separate trusted source; for E304 preserve data and investigate; for E404/E402 stop writes and seek storage review. Do not use automatic FAT repair, formatting, defragmentation or delete books to satisfy an estimate.

## Host commands

From repository root, on a permitted standard GitHub runner with reviewed inputs:

    python3 tools/recovery/test_recovery.py -v
    python3 tools/recovery/recovery.py reference /path/to/offline/documents
    python3 tools/recovery/recovery.py candidate /path/to/offline/documents \
      --manifest /path/to/manifest.json --launcher-receipt /path/to/launcher/build-result.json \
      --manifest-sha256 AUTHENTICATED_HEX --receipt-sha256 AUTHENTICATED_HEX
    python3 tools/recovery/recovery.py plan /path/to/evidence.json --state /path/to/state

The reference checks original pinned asset bytes. Candidate transport checks exact expected names, lengths, hashes and metadata binding, using existing verification primitives. The data template is embedded, not an additional offline delivery file. Both pin values must be obtained separately through a trusted HQ channel; a package cannot authenticate its own pins. Candidate transport does not parse the embedded ELF, decompress payloads, verify signatures or prove that claimed metadata is true. Actual production signing, raw image checks, binary binding and provenance remain separate gates. Use an immutable/quiescent scratch directory, not a live mounted device; these checks are not race-safe against concurrent file modification. No credentials or device identifiers in repository evidence.

Planning takes operator-collected JSON, not a signed authorization token. Its flags are claims, not measured hardware facts. A zero exit code means REVIEW_ONLY, not permission to install. STOP exits 2; malformed evidence exits nonzero. For first install, the state path must not exist, and the absence must be independently confirmed. For evidence field names and examples see evidence() in test_recovery.py. Minimum free space is intentionally conservative: 64 MiB reserve plus full packed system, staged system and, only if absent, new data. It gives no overwrite/cleanup credit and excludes off-device backup storage. Existing stock free-space and allocation checks still apply; actual staging extents need measurement. Uninstall has no executable operation.

## Proposed transaction / migration contract (not implemented on Kindle)

1. Quiesce Android and verify stock OS entry, identity, power, mappings and exclusive access. Back up stock documents and jailbreak recovery material per owner-approved procedures without exposing private material.
2. Capture offline Android data.img, system.img, state, matching entry/payload and version/format/app-signing inventory to independent storage. Verify exact byte counts and SHA-256 readback and perform restoration rehearsal on disposable copies. A same-drive copy is not an independent backup. No implicit migration of app data across certificates or incompatible schemas.
3. Stage candidate alongside old image, verify all bytes and mappings. Require sufficient free space; otherwise stop rather than overwrite. Persist transaction ID and old/new hashes, backup identity and stage status. Recheck identities after interruption.
4. Persist switch intent and sync files and parent directories before selection. The precise selection protocol must be agreed with Teams 2/3 because FAT is not journaled and current entry expects fixed paths. A rename alone does not establish durable atomic multi-file selection. Never switch bootloader or stock partitions.
5. Boot only in authorized campaign; accept fresh Android report tied to exact candidate incremental and transaction; confirm apps, documents and stock reboot. If boot fails or selection is ambiguous, preserve both generations and use reviewed rollback. Do not restore stale data over newer data automatically. Application signing mismatches require owner-selected exports and fresh install or supported migration.
6. Retain previous release and backup until explicit cleanup review. Uninstallation: disable entry only after stock boot and backup checks; remove only verified Android-owned files after explicit review. No wildcard deletion of documents, extensions, jailbreak, or stock partitions. No deletion implementation in this branch.

recover_phase() models seven durable checkpoints. A lost backup, invalid candidate or ambiguous previous system produces STOP_PRESERVE or REVIEW_ROLLBACK; no result authorizes mutation. Unit fault fixtures simulate observation after each boundary, not actual power-cut IO. Need future real FAT fault fixtures with the installer owner, including write/fsync/rename errors, full filesystem, stale/corrupt state, unexpected extents, foreign files, mount/USB races, and power loss during data and system writes.

## Owner / Team interfaces

Team 2: provide exact candidate manifest, launcher receipt, authenticated digest source, full binary and raw-image verification receipt and approved signature policy. Review proposed registry entry for tools/recovery/test_recovery.py in tools/run-tests.py; no registry or workflow change by Team 9 without agreement. No manual build/dispatch or artifact upload. Private artifact retention only after HQ confirms quota, access, retention and source/license requirements; no keys generated here. HQ owns signing keys and revocation/rotation policy; publish independently authenticated expected digest/signature and reject unknown, revoked or rollback-ineligible releases.

Team 3: agree future selection/journal format, raw data compatibility and safe retained-workspace migration; investigate read-only mapping evidence and ext4 identity; no image modification by Team 9. Teams 6/7: owner-selected offline file UI, explicit backup/restore and uninstall review, confirmation showing affected Android paths, no storage writes or silent data reset from UI. Never collect credentials or app secrets into diagnostics.

## English / Korean recovery guidance (planning only)

If Android hangs, the existing docs/install.en.md recommends waiting two minutes for automatic stock recovery, then holding power until the display changes (up to about 40 seconds). This is upstream guidance, not a Team 9 hardware result. Do not repeatedly launch an interrupted upgrade. Reboot to stock, disconnect active Android use, preserve existing files and logs, and request review before any deletion. Keep a separately verified installation pair. Do not reinstall an old jailbreak hotfix or change firmware as part of Android recovery.

Android가 멈추면 기존 안내에 따라 자동 복구를 위해 2분 정도 기다린 뒤 화면이 바뀔 때까지 전원 버튼을 누르십시오(최대 약 40초). 이는 기존 문서의 안내이며 Team 9의 실기기 검증 결과는 아닙니다. 중단된 업데이트를 반복 실행하지 마십시오. 순정 Kindle OS로 돌아온 후 기존 이미지, 문서, 로그를 보존하고 삭제 전에 검토를 요청하십시오. 별도로 검증한 설치 파일을 보관하고, 부트로더·파티션·탈옥 파일은 변경하지 마십시오.

## Acceptance campaign (not authorized yet)

- Host: run all recovery tests through existing common registry after coordination; retain test count and exact commit/run URL. Verify real authenticated offline pair and existing full candidate checks separately.
- Hardware: owner-approved PW3 exact profile, cold stock boot, jailbreak/library and document inventory; preflight space/extent/battery; clean offline install with network unavailable; stock reboot; baseline Android data/app inventory.
- Upgrade and rollback: independent backup and restore rehearsal; interrupted download, interrupted system write, data-write interruption on disposable clean data, low power/space and mapping failures; verify refusal and recoverability before retry. Do not intentionally power-cut a populated owner device before disposable-path acceptance.
- Confirm preserved data after compatible upgrade, explicit refusal of incompatible signing/format, restore recovery, stock reboot and safe uninstall; compare document hashes and verify jailbreak remains functional. Any failed gate blocks stable release. No hardware claim until actual evidence.

Status: initial software and tests; not yet executed on GitHub runner at creation time. No full installation, signing, physical backup/restore or uninstallation implemented.


## HQ continuation: executable transaction model

The common test runner now runs both recovery suites. No new workflow. The
simulator in tools/recovery/transaction.py uses two independent synthetic
volumes, separate volatile file bytes and directory links, and explicit
write/file-fsync/rename/file-fsync/directory-fsync operations. Two system/data
generations are retained; candidate data starts as a copy, never as an empty
template. Each journal record binds transaction, phase and all four hashes.
Selection and acceptance are records, not real bootloader or installer actions.
It models pre/post cuts at every operation and four crash variants per volume
(lost dirty state, early namespace, early full persistence, torn new bytes).
These are bounded hypotheses, not exhaustive actual FAT failures. It cannot
model FAT table sector tears, crosslink creation, controller write caches,
FUSE behavior, directory entry aliasing or cross-file physical corruption.
The existing installer source itself notes vfat is not journaled and that
file and parent fsync are both needed. In particular no atomic multi-file
commit or real-device crash guarantee follows from this simulator.

Backup readback: tools/recovery/backup.py checks a separately pinned schema-1
manifest with exactly system.img, data.img, state and Readom.sh records
(bytes and sha256), and optionally compares an independently restored copy.
It rejects same-file aliases; it cannot establish independent physical media,
device identity, ext4 health, or safe restoration on a live Kindle. It does
not copy anything or write to an image. Use only quiescent copies; manifests
and hashes must be kept private. Stock document and jailbreak backup remains
a separate requirement. The old data copy is retained even if a candidate
fails; rollback after actual Android writes requires explicit reconciliation
of newer data, not automatic overwrite from backup.

Migration model requires verified complete package-to-certificate inventories
and compatible data format. Changed signatures, omitted applications and
unknown data format stop whole-image migration. An app-level export/import
workflow needs its own approval and implementation. Do not replace original
signed APKs or rename the Readom.sh transport until Team 2 agrees the exact
manifest/ELF/ZIP lookup. HQ reports E201/E202/E302 filename overflow; Team 2
owns fix and Team 4 checks full bilingual screens (#29). No name truncation.

The original install/uninstall planner is advisory only. Fragmentation
evidence must be collected from reviewed stock FAT mapping; no host extent
count is proof of safe device allocation. Keep the previous system and backup
after simulated acceptance; cleanup and safe uninstall require explicit owner
review. No physical testing, signing keys, uploads or manual dispatch.


## Installer integration v3 (HQ #22)

New host-only selector/journal module generation.py and actual C installer fixture
test_installer_integration.py. The common registry conditionally runs this with
the same pinned zstd archive and Linux compiler as the existing installer suite.
It imports the existing build/test harness, compiles the unchanged install.c and
unpacker, invokes inst_ensure through test_driver, and uses disposable separate
user roots; no new workflow or device access. This is a second small native host
compile, not Android/kernel compilation. The candidate gets a cloned data.img
and old state but no old system image; C installer builds system in the candidate
root. The current C entry still accepts fixed user/android paths. A real shared
volume does not magically provide two separate user roots: Team 2 needs an
explicit validated generation-directory parameter (no arbitrary path, no symlink
or traversal), reviewed lock covering both generations and separate report/state
paths; Team 3 must align boot/build_entry.py config, kernel/initramfs, and
TestFileInit.h (system and data must be siblings) with selected generation.
Never select a candidate path using a mutable unverified journal string.

Storage: 512 MiB system + 1792 MiB data = 2304 MiB per generation, 4608 MiB
for two; incremental on-device requirement is 2304 MiB plus packed payload,
64 MiB stock reserve, report and journal, allocation rounding. Independent
backup has its own separate capacity floor. Current planner's earlier in-place
estimate does not fund clone rollback; use storage_plan before staging.
Actual free space may be far below this; no destructive fallback, do not
promise two resident generations on a 4 GB device. Alternative: verified
off-device retention and explicitly owner-directed restoration, not a locally
bootable rollback. Need exact entry/metadata sizes and device allocation
geometry, actual statvfs/mapping checks before proceeding.

Journal: append-only backup/staged/trial/accepted records, checksummed bytes
bound to transaction ID, old/new system digests, initial cloned data digest,
both entry digests, backup manifest pin, format and candidate incremental.
Publish temp, flush, fsync, rename, fsync destination, fsync directory under
exclusive lock. The host helper is fixture-only; no safe concurrent writer or
real FAT durability claimed. Reader rejects malformed/missing predecessor,
unexpected files, incomplete publication and regression below independently
held phase floor. Real production external authenticated floor is unresolved;
without it no unattended rollback after a lost journal. Actual boot/report
must bind transaction, fresh boot epoch and candidate incremental plus verified
data identity; the current upstream report does not provide the full contract.
After trial, changed candidate data requires owner-reviewed reconciliation
and separate export/backup; never overwrite candidate or old data. Acceptance
receipt in fixture is synthetic, not actual stock reboot or app validation.
Even accepted candidate is retained alongside old generation and backups.

The real C fixture exercises three process exits at system progress cutpoints,
resumes, E401 storage and E402 state-read gates using existing shim and an offline candidate
stage. It verifies byte preservation of the prior system/data/state and
protected sentinels. The fixture also verifies an independent-directory backup and restored copy with the existing backup verifier; physical media independence is not established. Separately, 48 real-file journal operation exceptions
(before/after write, flush, sync, rename, renamed sync and directory sync
across four phases) exercise selector fail-closed behavior. These are host
process/exception tests, not power cuts or filesystem durability evidence.
No stock OS partition, device mapping, bootloader or physical writes.

Uninstall inventory gate is review-only: require exact owned/observed hash
inventory, explicit consent, independently verified backup and stock boot.
Unknown files refuse cleanup. Team 7 library index remains in full image
backup; do not assume SAF grant validity or migrate signer/UID data. Retain
owner-selected exports separately, never inject grants. Actual data recovery,
production signer trust and independent physical media identity remain
unimplemented. Team 2/3 must review interface before touching shared files.


## Storage-constrained PW3 recovery (v4)

HQ accepted 56/0/21 host CI at a7e7175, run 46115472291. Two complete local
generations require 4.5 GiB before overhead; they cannot fit on a 4 GB PW3.
Do not shrink existing data or make destructive space. Use one active
generation and two independent off-device snapshots (before upgrade and after
candidate trial), plus separately retained source package/entry/receipts.
Normal USB copy by the owner from stock Kindle OS is the intended transport.
No development or build on the owner's computer is required; verification
commands are source deliverables for a later authorized recovery tool, not
instructions to perform physical testing now.

tools/recovery/offdevice.py is read-only. capture emits a manifest from
quiescent collected files (system.img, data.img, state, Readom.sh in a
single verification directory); it reads them twice and checks state/system
identity. Entry script lives in documents on device; copy it separately
into this directory, do not move it on the Kindle. transfer verifies source
and independent copy against the independently retained manifest pin; rejects
same-file aliases. Different st_dev is informational, not physical independence
proof (partitions can share hardware); owner must confirm independent media,
stock reboot and exclusive access. No private snapshots, manifests, device
identifiers, app contents or keys in GitHub. Snapshot pins are integrity
evidence, not signatures. Stock documents and jailbreak backup/recovery
materials remain separately verified; no stock modifications.

binding consumes the pinned schema-3 entry receipt and schema-1/2 launcher
receipt, verifies actual snapshot system/entry digest, state version/boot hash,
installer metadata, incremental, exact payload name, system/data paths,
geometry and kernel/initramfs receipt identity. Current production
boot/build_launcher.py installer_inputs explicitly requires android/system.img
and android/data.img: for one resident generation preserve those paths and
select the exact matching immutable entry/config generation by hashes, not by
a writable slot pointer or new filename. Team 2 must bind the generation
transaction and verified package/signature/embedded binary evidence; Team 3
must bind preinit mapping, report epoch and actual system digest. Current
report incremental alone is not a transaction acceptance token. Receipt
binding is not ELF parsing, signature verification or authorization to boot.

Capacity: one local 2304 MiB image set; calculate additional payload (unless
verified already present), entry allowance, 64 MiB stock reserve, journal
and report allowance. Credit existing system allocation only when exact
size, FAT ownership/extent mapping and exclusive access were verified.
Otherwise charge full system size and refuse if insufficient. No credit for
deleting documents/data; existing C checks remain mandatory. Off-device floor
reserves two complete snapshots, payload and metadata allowance; stock backup
and additional package sizes must be assessed separately. No local instant
rollback. A failed in-place upgrade can leave the old system unavailable.

Recovery: before trial verify previous snapshot and preserve its matching
entry and package outside Kindle; keep a pinned transaction record outside
the writable user store. During interrupted write, stop, preserve all
surviving files, reverify independent backups and require owner review.
restore-status compares each file against the pinned backup and marks
missing, partial/different, unsafe alias or verified; it never copies or
authorizes boot. Do not launch Android with an incomplete restore. Only
after full readback, actual package verification, safe mapping, stock
identity, journal/transaction and entry binding can Teams 2/3 review boot.
Restore system/data/state/entry as a matched set, not independent selection
by filename. Physical restore order and durability barriers still need owner
approval and implementation. The host fixtures exercise partial manual
copies, completion, corrupt backup and hardlink aliases; no real FAT claim.

If the candidate ran, take a fresh independently verified candidate snapshot
before any restore; compare current data digest with the captured candidate.
Both source/copy transfer receipts must match the respective snapshot pins, roles and transaction. A stale snapshot stops. Any data change from previous snapshot returns
PRESERVE_CANDIDATE_AND_RECONCILE; no automatic overwrite or silent merge.
An interrupted candidate without ready state cannot use the full generation
snapshot gate; use capture-salvage and verify-salvage for independently pinned raw data.img readback; preserve other surviving files separately and seek reviewed salvage. Raw copy verification is not ext4 health, app compatibility or a restore approval.
Even unchanged data yields RESTORE_REVIEW_ONLY. Team 7 library index and
signer/UID state remain in the image; exported documents may be reconciled
only via owner-approved app-level paths; copied SAF grants are not trusted.
No device writes, deletion, signing or physical media verification here.
