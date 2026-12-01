<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors -->
# Alpha 002: GitHub-native preview supervisor — source candidate, HOLD

Controlling decisions: HQ issue #6 comment 7303731611 and Team 1 issue #5
comment 7303548220. This detached successor is not a published workflow,
approved runtime, successful run, ROM candidate or release.

## Scope

The separate alpha002-guarded-preview.yml is manual, first-attempt, owner,
repository, main and exact-checkout scoped, with read-only permissions and
an explicitly named protected environment. It accepts no ROM input.
Legacy phase4-reference-build.yml is byte-identical. No RSA authority
remains active; historical signature entrypoints deny. The owner must
approve the exact already minted run/attempt/job/checkout/workflow,
plan/environment/runtime-manifest, expiry, log retention and prior
evidence identity using the GitHub approval-history comment
ALPHA002 followed by the canonical record SHA-256. No broad reusable
boolean is sufficient. Quota confirmation is additional, not authority.
Independent HQ review of authentic terminal logs and API records remains
mandatory. A missing protection field, approval, rootfs or tool is HOLD.
There is no configuration change in this candidate.

The root bootstrap authenticates exact supervisor and import source bytes
from the dispatched commit before executing them. The supervisor reads
actual GitHub API run, attempt-specific jobs, workflow, environment,
approval history, branch policy, current tree and source ancestry. The
one-use platform identity is the run ID, attempt 1 and single gated job.
An exclusive local consumption marker denies same-run reentry. Nested
calls inspect the sealed state; they do not consume again. Rejected,
failed, cancelled, lost and skipped runs are consumed; no retry. HQ must
reconcile all attempts outside the worker.

The rootfs must already exist at /opt/alpha002/preview-root, with a
root-owned manifest at /opt/alpha002/preview-manifest.json. There is
deliberately no installer, checkout action, download or dependency
provisioner. The manifest covers exact regular-file bytes/modes and
directory inventory, the entire tracked Git tree plus immutable object
store, exact host executable and import/loader closure, and worker
interpreter, renderer, converter, Git, font and observer roles. Full
authenticated Git tree inventory is reconciled. Historical in-tree
artwork is source evidence, not an input to the prospective rendering.
Only environment, closure, public-log review and observer build JSON are
accepted from the rootfs input directory. No ambient host filesystem is
bound into the worker. Root and the authenticated GitHub platform are
trusted; this is not a defense against a malicious host root.

The supervisor creates a cgroup v2 with 512 MiB memory, zero swap,
48 PIDs and a 50% single-CPU quota, and places the tracer before exec.
The child receives a 63 MiB / 4080-inode tmpfs plus 1 MiB / 16-inode
private dev tmpfs. Mandatory private mount, PID, network, IPC, UTS
and cgroup namespaces; read-only root and admission record; actual
UID/GID 65534, no capabilities, no new privileges; seccomp blocks
sockets and namespace creation. No child token. 120 seconds whole
admission deadline including bootstrap with 20-second cleanup reserve;
bounded per-file trace and combined 8 MiB public log. Supervisor
address space and CPU have additional limits. Actual kernel calls and
readbacks fail closed. Cleanup independently kills the cgroup and unmounts
scratch; no successful terminal marker if cleanup fails. Runner loss
remains a consumed attempt, not evidence of cleanup.

The observer C source interposes actual Pango/Cairo layout calls to
report resolved font file/index, embolden state, actual glyph IDs and
clusters after the render call. It denies unsupported faces and split
runs. Both render passes must supply the complete observed glyph report,
strict opaque raster decode before grayscale, exact normalized SVG,
identical output bytes and repeat evidence. Root strace observes process
exec/exit and successful openat calls from before the child starts,
including actual renderer/observer/font use, and the supervisor
reconciles output independently before printing a terminal transcript.
The trace parser deliberately denies unsupported or incomplete trace
formats; no requested-argv substitute. Actual observer ABI, renderer
call coverage and trace format have not been tested.

The preview may only emit the exact PGM, PNG and normalized SVG via
bounded canonical public log chunks after an explicit owner log-rights
record. No artifacts or production approvals. Owner appearance approval
alone is not log redistribution, exact runtime or rights approval.
The source ancestor must be distinct and exact-closure-identical;
a later reviewed descendant is required for the prospective preview.
Both checked-in approval lists remain empty. A future control/Alpha
stage still needs separate committed runtime and integration approvals,
actual independently accepted preview and same-checkout control evidence.

## Future build evidence, explicitly denied

Separate future build workflow identity and admission record, complete
source set and actual observed compiler/linker/QEMU executions are
required. Source validators reconcile stage admission, terminal receipt,
complete unpacker source set, actual QEMU invocation and posthash
records, six-member stored ZIP inventory with independently reconstructed
manifest/config/sums/provenance, archive length, launcher receipts and
cleanup. Historical handoff/branding parsing consumes the exact pinned
bytes. The driver explicitly denies every non-preview stage before
work; no actual build observer, build cgroup or build memory budget is
provided. Archive readback requires accounting for two 220 MiB copies,
other live build buffers and all child processes; the preview memory
limit is not a build limit. No compile, ROM edit, signature, QEMU or
ZIP has been produced. Future build validators are source drafts,
not a demonstrated complete production evidence chain.

## Remaining concrete prerequisites

No existing rootfs/manifest, static strace, reviewed compiled observer,
actual Pango ABI receipt, exact Git object/tool/import closure or
owner public-log record was available. No actual GitHub environment
configuration, token entitlement, environment variable availability,
run/job approval timing, retention, cgroup delegation, namespace,
seccomp, trace format, host file closure or free-runner resource fit
has been demonstrated. The fixed rootfs and static tracer are strict
requirements, not assumed standard Ubuntu runner components. The
bootstrap will deny if absent. Need separate HQ-authorized bounded
capability proof and exact provisioning decision after source review
and ordinary CI. No acquisition or setting change is authorized here.

All existing 57 test method names are retained; new synthetic native
admission, observer, trace, cleanup, source-inventory and build-binding
regressions are included. No exact sandbox materialization established
for this successor; no methods executed here. Original 28-method
execution evidence belongs solely to its original candidate; 29
previously blocked methods remain pending. No synthetic fixture is
actual GitHub, renderer, compiler, QEMU or kernel proof. Ordinary CI
requires separate authorization. 42/70 planning minutes remain,
0 reserved; actual billing and fit unknown. No production, native
R0–R5, P1–P5, privileged policy, SDK, compiler, scanner or recovery
barrier is changed.
