<!-- SPDX-License-Identifier: Apache-2.0
     SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors -->
# Alpha 002 reference-derived readiness — HOLD

HQ issue 6 comment 7295354221. This is a detached source review proposal only,
not a workflow, a release, an approved manifest, or an executable packaging lane.
The sole parent is frozen main 72ed339826ffd9804d0af70475451fba2cf8421b.
No existing paths are changed. All approvals remain empty. No tests or builds ran.

## Scope and exact origins

- PR 15 at 35ef931921bba165b66a45c53bc09b12f83162c9: retain the exact
  visual-review JSON blob 9338c3485b339c3aa0daacb14ccba31faf90a478 under
  alpha-002-branding-receipt.json in this directory as historical evidence.
  It includes historical icon/boot review entries, not runtime approvals.
  The existing sleep SVG blob 2735ad1082075f10712e71cee326ce0f6e3821b and
  runtime renderer ad2055dbf208ef5532b951f23617a830ff878801 already match
  render source 765508cb4e06ee11f487e1942af45a7a900b35cf. No preview PNGs,
  boot art, WeRead, localization transform, renderer workflow or mixed manifest
  are imported. The original PR remains the review source.
- PR 14 at 069005cbf68c64a3eea5ffe7aca88b829caa1d41: exact
  sleep-render-handoff.json blob 4f5d585fdd58672ac3fc0fedabc60ca730fb6993.
  Only English IME source permission/component checks are adapted from
  candidate_intake into the new isolated alpha002_preflight.py module.
  No replacement of the main intake, no E Ink permission expansion, no policy
  probe or test registry changes.
- PR 18 at 63aabcab57b55f9c1bf186aee5ae0fb465ed9fac: exact empty
  posttrial-review.json blob b8157ac1c4cf59c05915bad7825caa7ff1d3b9ed;
  adapt exact receipt/approval and unsigned/signed payload comparison into
  the isolated module. The sidecar approval is NOT an approval for system APK
  insertion. The old build-commit constant 0f38b467 and E Ink allowlist are
  not copied. No refresh_ticket, native code, workflow or test imports.

The new module has no CLI and is not registered or called by any production
entrypoint. It returns HOLD even after prerequisite checks. It cannot approve
or sign a package, establish actual API27 signer/manifest validity, authorize
installation or write an image. Future invocation requires separate review
of input confinement, immutable scratch, SDK tools, actual build/receipt
authority and all negative fixtures. Source-tree identity checks in this module
are not a full materialized source closure check; the future build driver must
verify every file and reject extra/ignored files before/after build. All current
tests, privacy scanner95, existing SDK and compiler locks remain untouched.

## Explicit blockers (do not bypass)

1. The render source commit is not an ancestor of frozen main; exact existing
   SVG and renderer blob agreement does not satisfy ancestry. Keep the original
   manifest asset_commit and require_ancestor gate. A separate HQ decision
   must establish a reviewed history-preserving source integration with an
   exact bounded tree delta, or an independently reviewed provenance contract
   that authenticates the actual render source without misrepresenting ancestry.
   No parent graft, fake commit substitution or merge in this candidate.
2. Visual approval and both exact sleep review lists are empty. Original P5
   1072x1448, maxval 255, 1552273 bytes, before SHA256
   d705a0bb0a95936f8177b55c9e11489550266cbbfbabd8252e9e9b0411ce8627,
   proposed after SHA256
   484db1119f21e2a4448ada6592bd4f0e837d6d9e1b56150e4e8436376efe6607.
   Use the actual regenerated PGM, not PNG. Owner/HQ art approval and independent
   renderer/font/tool/source/license review are mandatory.
3. Main edit_image.py allows only Alpha 001 incremental; reference-repack.py
   accepts only the exact Alpha 001 manifest and workflow only control/alpha-001.
   A later distinct reviewed editor/packager/workflow contract is required.
   Do not rename Alpha 001, weaken its manifest checks, pass an old control
   receipt on a new SHA, or write a second image with the old incremental.
   Proposed distinct equal-length incremental ooonana.alpha.000100.00002
   remains unapproved. Final raw digest must come from actual verified output,
   not a guess. Preserve the Alpha 001 base hash
   f84d8ad1a369e2e2478cefd4e84ad75db17cb88ccfc96fe87681c44dc8eab227.
4. PR18's historical APK build identity is stale. The eight English keyboard
   source files are identical across accepted trial004 source e1f261153eb4b07d7b0c910bda0585daa0895828
   and frozen main. Current shared compiler blob c99f23bacf0955e7e9ae4abd66dc1533aca695ba;
   approved SDK lock c3abf1965a8f164428b97d0e14699bc2aeff6d60ee5c91becb80d1a13b55dc1b.
   Actual trial004 unsigned APK was 11276 bytes, SHA256
   402dea03c6251e866e4c596d5b216d932fd23a9304b1ec4cf1cc9e8558edb9d3,
   not retained. Future exact current-checkout receipt, actual reproducible
   unsigned bytes (match historical payload or separately review differences),
   actual locked aapt/aapt2/apksigner API27 verification and permanent
   independently approved signer required. No use of the smoke certificate,
   no system signer, no key creation or signing here. Review actual compiled
   zero permissions including implied/declared variants, sole protected IME
   service, API27, no shared UID/native/optimized payload, exact source/compiled
   component closure and package/signature collision against reference inventory.
   Retained Android data collisions and user selection remain hardware gates.
   Existing system APK approvals stay empty. No embedding or data seeding.

## Future same-checkout strategy (not authorized)

Keep one exact reviewed main successor SHA throughout. Preserve original
owner/repo/first-attempt/quota/SHA and successful same-SHA control gate.
Historical control 46116902963 and Alpha 001 46117325045 on 4211e7c5 are
evidence, not admissible control for the new checkout. Use two separately
authorized first-attempt jobs on the same SHA, reconcile actual successful
control receipt/run/job/attempt/cleanup/zero artifacts before Alpha002.
No automatic retry or old-SHA dispatch. No branch/workflow changes now.

Control: reacquire only the exact verified Readom release pair, verify lengths
7828380 and 190831781, SHA256
20a7f7e86860ccdb35d05cadf9d7e15e8c3204e952bebff94c828e28401c8ac1 and
497fc91910211839f83d1bff711ad05325fb6ad2778bcdd973feba58f054fc1f;
exact raw 536870912 bytes SHA256
968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a.
Verify full original bindings, source-compiled installer/unpacker, exact
original kernel/modules/ramdisk/data-template/ART/cmdline, released fonts,
two identical launcher builds, actual ELF, QEMU system/data and ZIP readback.
Record observed identities and resource counters. No retained control binary.

Alpha002 on fresh runner: repeat exact input verification and recreate and
independently verify Alpha001 from original. Then on disposable image only
approved equal-size sleep and distinct incremental edits, verify full exact
diff against both bases, block mappings, xattrs/ownership/mode/inode flags,
fsck, original APK/ART/fingerprint/Chinese artwork and original boot/module/
ramdisk/policy/data-template identity. No variable-size allocation or APK
embedding. New schema4 packed/raw digest and version, new preinit/launcher
release identity, exact rendered filename/screen/ELF/boot bindings, two
identical launchers, old report rejection and actual QEMU 15/15 system/data,
exact ZIP members/readback and tamper negatives. No raw/data/template/log upload.
No independent kernel or platform compilation claim. Distinct observed final
raw/packed/launcher/ZIP digest, never prefill success. All original runtime
and recovery authority barriers stay in force.

Optional keyboard: separate first-attempt reviewed lane on the same checkout
with the immutable SDK lock, all mandatory host/compiler/D8/permission checks,
actual unsigned receipt and reproducibility comparison, exact independent
stable certificate and API27 signer verification, unsigned/signed payload
equality. Signing architecture must be approved in advance, e.g. a separately
authorized owner-controlled signing step; no key in Git, logs, artifacts or
general runner environment. No signing without owner-approved secure key
custody and independently authenticated signature/hash. If the sidecar cannot
fit the approved budget or be securely signed and verified, omit it; core
branding remains the only candidate. No external worker or owner-machine use
is approved here. Do not carry forward old authorization or use a debug key.

## Resource admission and terminal retention

42 of 70 planning minutes remain, zero reserved; actual settings/billing
unknown. Existing 16+20 outer caps leave only six minutes, cannot add existing
10-minute APK lane. Proposed tighter separate caps for review ONLY: 12-minute
control (3 admission/provision, 7 build/evidence, 2 cleanup/terminal margin);
16-minute Alpha002 (3 admission/provision, 10 edit/render/build/evidence,
3 cleanup/terminal margin); optional 10-minute whole keyboard lane including
provisioning/build, authorized signing handoff/verification, cleanup and
terminal margin. Total 38, leave 4 unallocated; no assumption a signer handoff
can fit. If it cannot, omit keyboard. No new paid budget or reservation.
Caps are not measured and cannot be implemented unchanged with existing
workflow. Preserve fail-closed deadlines and no retry. Historic command
187.41/387.43s, RSS234152/388008KiB, sampled disk 3629252/4366216KiB
are lower-context historical observations, not guaranteed new-job maxima.
Propose admission at least 10GiB free scratch, 2GiB residual floor, hard
6GiB scratch working cap including transient copies, 8MiB system reserve,
and 220MiB package cap. Require actual measured prospective occupancy,
inodes, memory/CPU limits and package/tool acquisition manifest including
CA, zstd, compiler/unpacker tools, fonts/renderer, SDK and all setup bytes
before authorization. Current 8GiB initial preflight and sampled disk logs
are not hard enforcement. Two reference pair acquisitions total 397320322
decoded transport asset bytes before protocol/other provisioning; full
network and total host cap unresolved. Use bounded exact provisioning,
no unapproved install or fallback; approve exact runner/driver beforehand.

No current artifact approval. Future candidate retention only after owner
confirms storage and lawful distribution/source-offer obligations, exact
allowlist, access control, retention and expected digests. Proposed cap:
one candidate ZIP <=220MiB, one optional signed APK <=16MiB, receipts and
manifest <=1MiB, payload <=237MiB before upload wrapper/metadata and any
source/license materials; storage overhead and required source materials
must be independently accounted for. Prefer one-day controlled retention,
no cache, no automatic release. Never retain unsigned APK unless separately
approved for signing transfer with a strict separate cap, no private data,
device logs, credentials or signing keys. Artifact API/receipt reconciliation
must establish exact output list or zero artifacts where retention not
authorized, verified cleanup and actual terminal success; incomplete or
conflicting evidence is HOLD, not permission to retry. No artifact available
today.

Reader Hub then Launcher sidecar work is separate; preserve original release
order and do not credit Phase5. PR31 and all frozen PRs unchanged. Preserve
R0-R5 and B1-B5/C1-C8/T1-T7, original Readom kernel/platform/apps/SELinux,
boot/recovery and all privacy/authority barriers. No tests, native acquisition,
implementation of image writing, workflow changes, merges, publication,
release or physical actions authorized by this proposal.
