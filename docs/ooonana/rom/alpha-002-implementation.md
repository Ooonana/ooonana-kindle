<!-- SPDX-License-Identifier: Apache-2.0
     SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors -->
# Alpha 002 isolated implementation successor — HOLD

HQ issue 6 comment 7298413393 and Team 1 security review issue 5 comment
7297928809 / issue 6 comment 7297937373 control this work. HQ owner artwork
change 7298541961 supersedes the original planned design; Team4 source handoff
7298629300 supplies exact blobs. This successor is based on
4a791a15c0118378ed9e7254b114fdc3332f95ff. The original five-file
readiness document and historical receipts are retained as historical evidence.
The labels P1-P5 below mean Team 1's requirements, not the earlier readiness
report's numbering. No tests, rendering, image edits, builds, signing,
workflows, branch publication, merges or artifact retention were executed.

## Implemented bounded components

- alpha002_inputs.py: descriptor-relative no-follow ancestor traversal,
  regular single-link bounded reads, identity checks, private scratch,
  hash-verified copies, strict JSON, complete file and directory closure,
  original ZIP filename and local/central checks, collision and metadata
  rejection, bounded actual deflate expansion/CRC, exact ZIP envelope and
  APK signing-block framing. Strict extra-field acceptance (zero padding
  and Android alignment) is intentionally fail-closed; actual compiler
  archive compatibility has not been tested. Signature-block framing is
  not cryptographic APK signature verification.
- alpha002_preflight.py: harden existing historical gate without replacing
  its original ancestor requirement; materialized keyboard file/mode/byte
  closure, exact receipt fields, compiler isolation, accepted SDK lock,
  independent terminal-evidence digest and approved sidecar binding. The
  actual build source is a true ancestor of a later approval checkout, so
  the build receipt does not have to be committed into its own source.
  Payload checks consume bounded immutable bytes and rehash both files and
  source. Still HOLD: no authenticated live terminal evidence provider,
  actual API27 v2/signature/compiled manifest verification or signer trust.
- alpha-002-composition.json: exact unapproved plan, not a permission.
  The owner-selected 1191-byte source and Team4 contract are imported
  byte-for-byte from detached eb60eb3320c5a03691fb300be1d5e21bea9652e5;
  this is not a merge or ancestry claim. Historical source
  765508cb4e06ee11f487e1942af45a7a900b35cf and its output receipts remain
  historical only. Prospective source commit, asset_commit and new PGM
  digest are null. A future reviewed actual ancestor containing the exact
  owner source and local implementation closure must be pinned in a later
  committed render admission. Frozen main is not the owner source ancestor.
  The original historical gate is unchanged. Both approval manifests remain empty.
- alpha002_artwork.py: exact source identity, deterministic permitted
  XML normalization (1072x1448 xMidYMid meet, DejaVu Sans, currentColor
  resolved), PGM/white corner/top100/contrast/mark and text-band checks,
  lossless bounded deterministic PNG codec and pixel equality. The first
  preview render has its own committed source/environment admission, not
  image-edit permission. Later independent review must bind actual
  preview run/job/log/artifact evidence, exact source/plan/environment,
  all four actual output hashes, owner runtime approval and rights/notice
  review digests. The prior preview checkout must be a true ancestor
  with the exact local closure and committed preview admission. Both the
  exact post-trial runtime review and existing integration approval of the
  actual asset manifest are mandatory before control/Alpha002. Independent
  authentication and rights confirmation are not provided by this source.
- alpha002_render.py: two-pass sleep-only render in separate private
  scratch lanes, explicit pinned tools/fonts, actual font resolution,
  white background and aspect-fit without pixel repair. Compare complete
  PGM/PNG/normalized bytes; revalidate closure and source. Schema2 receipt
  records actual observed hashes; control/Alpha002 must reproduce the
  independently reviewed preview outputs. No old artwork digest is an
  active target. Proposed 120s after verified provisioning and 64MiB
  scratch are not measured or whole-job enforcement. No boot/icon render.
  Complete runtime dependency/loader/config/namespace attestation and
  enforceable job limits remain future admission requirements.
- alpha002_control.py: explicit same-checkout terminal control validation
  (no assert); independently authenticated approval digest, exact workflow
  blob/ID, owner/repo/main/first attempt, mandatory steps, raw job-log
  digest, exact distinct render/control/terminal markers, original
  raw/packed/template/compiled identity and zero artifact metadata.
  The future trusted authority adapter and actual control marker production
  are absent. Synthetic test evidence does not establish real authority.
- alpha002_compose.py: future gated scratch-only reproduction of exact
  original -> exact Alpha001 (legacy editor and independent verification)
  -> Alpha002 using only existing build.prop incremental and English
  sleep data, disjoint block mappings, full exact diff against both bases,
  unchanged metadata/xattrs/ART/APKs by byte preservation, fsck/readback,
  source rehash and no-overwrite final publication into private scratch.
  Proposed incremental ooonana.alpha.000100.00002; no actual final digest
  until verified output. Never changes legacy Alpha001 manifests/editor.
- alpha002_packaging.py: source-only prospective preparation from exact
  reference pair, original extracted kernel/module/ramdisk/template,
  original data geometry and ART/modules, approved fresh render and
  verified composition, actual schema4 payload emission and roundtrip,
  original released fonts and preinit system-only rebinding. Independent
  actual compiled helper verification compares repeat binaries, embedded
  helper, exact ELF symbols and release pointers, original boot/template
  bytes, actual manifest, screens, URLs, CA and incremental. It deliberately
  stops at HOLD, not installer/ZIP/QEMU acceptance. The future actual
  installer screen/launcher build driver, QEMU 15/15, ZIP construction/
  readback and terminal retention/cleanup are not implemented by this
  successor. No workflow is modified or invokes these components.
- test_alpha002_contract.py: synthetic source-only positive/negative
  definitions including actual byte-level ZIP and path operations,
  strict JSON, source closure, property edit and full diff, real Git
  prospective provenance checks, mock authenticated control evidence.
  Registered once in tools/run-tests.py. No test was executed.

## Controlling remaining gates

P1: Composition source is present, actual image/render/installer evidence
absent. Owner source selection is not runtime acceptance. Require separate
preview admission, exact actual preview output and independently authenticated
terminal evidence, owner final appearance/rights/license confirmation, exact
post-trial runtime review and integration approval, fresh actual control and
Alpha002 render receipts from the same checkout reproducing the approved bytes,
complete immutable input and output/metadata/hash verification. Preserve
original fingerprint, Chinese art, PinyinIME/Launcher3Go/WeRead, APKs/ART,
original kernel/modules/public ramdisk/platform/SELinux/data/recovery.
Actual compiled helper is not a boot or antirollback claim.

P2: No current workflow supports Alpha002 or produces the prospective
preview/control/terminal markers. The source proposes a terminal preview review
job identity for future HQ review, not a dispatch or allocation; the artwork-only
caps do not authorize a separate hosted job. Future approved driver must bind exact stage and
checkout, first attempt, trusted authenticated HQ control digest, actual
terminal log/job/artifact records, full host dependency admission and
resource enforcement; no old control reuse, retry or assert-only gate.
The preparation and compiled verification functions are intentionally
not a complete packaging lane. Need actual screen/launcher compilation,
QEMU system/data 15/15, independently verified final ZIP and terminal
evidence before any packaging acceptance.

P3/P4: Optional English IME is not part of the branding core. No APK is
retained. Actual final stable signer, independently authenticated build
receipt and terminal raw evidence, full SDK/JDK/tool/loader closure, actual
compiled source/manifest/component equivalence and API27 v2 verification
are still required; signer and system/retained data collision and version
checks remain mandatory. No key, signing, system insertion, data seed,
auto-enable, downgrade, signer substitution or installation.

P5: Actual component/license/source/redistribution clearance, scanner95
and independent private denylist verification, exact artifact authorization,
quota and retention remain open. No binary retention or release.
Reference-derived outputs remain independently_compiled=false,
kernel_compiled=false, aosp_compiled=false, hardware_verified=false,
production_authorized=false. R0-R5, B1-B5, C1-C8, T1-T7 and native,
security, authority, recovery and namespace/anchor barriers unchanged.

## Resource decision remains HOLD

42/70 planning minutes remain, zero reserved. Prior illustrative
12 control + 16 Alpha002 + optional 10 IME = 38 leaves 4; core 28 leaves
14. These figures do not yet account for the initial preview review and revised
render gate. No measured new wall-time fit or authorization. Two fresh reference
acquisitions are 397320322 exact asset bytes before other provisioning.
Admission proposal 10GiB free, 6GiB working scratch, residual 2GiB, system
reserve 8MiB, ZIP <=220MiB. Exact full provisioning/host runtime closure,
process group deadlines, hard cumulative scratch/network and CPU/RAM
enforcement and cleanup must be separately reviewed; checks in these
modules are not whole-job enforcement. Reconcile actual required copies
and measurements before approving a cap. Retention at most one candidate
ZIP and optional signed APK plus bounded receipts only after approval
(237MiB payload illustrative before wrapper and license/source obligations);
no cache, raw/data/template/private logs, secrets or automatic release.
If sidecar cannot fit secure signing and verification, omit it. No allocation
or authorization by this document.
