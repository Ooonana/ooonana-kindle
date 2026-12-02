<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors -->
# Alpha 002 preview provisioning interface — HOLD

Source-only layer for the disabled official-preview lane. It is not a workflow,
acquisition program, package installer, observer compiler or authority provider.
The historical native compiler track is unrelated.

## Supervisor interface

`alpha002_provision.official_preview` always denies. Team 3 must not wire the
private staging engine to a live workflow until separately authorized. The
trusted bootstrap must authenticate the owner/run/attempt/job/checkout,
environment protection/history and exact independent recipe/manifest approval
**before** acquisition or privileged project code. The recipe digest must be
bound to that independent run-specific approval, not derived and approved by
the provisioner itself. See the later offline review boundary below for the versioned admission
contract; the authenticated live integration remains unavailable.

The private `_stage_verified(recipe_raw, manifest_raw, approved, input_pool,
parent, deadline_ns)` returns a context manager over an exclusively created
staging directory. It verifies independently pinned bytes and stages regular
files only. It does not authenticate the supplied approval or observe an actual
hosted run. Tests use this internal interface with explicitly synthetic data.
The context is limited to the seal phase; it removes its temporary directory
on normal return or exception. Team 3 must design an exclusive authenticated
handoff to the supervisor's fixed root path and separately bounded lifetime
before any real use. Do not use this context as the preview lifetime or as
publication authority. No `/opt` writes or publication are included.

`verify_host_files(manifest, checkpoint)` is a separate root-only exact-byte
recheck of approved resolved host paths, with no symlink traversal, single-link
regular files and root-owned non-writable ancestors. It is not proof that the
bootstrap has already loaded only those bytes. The actual pre-root bootstrap
trust and complete loaded-host closure are Team 3 requirements.

## Exact data interface

All JSON is bounded and canonical (existing boundary canonical serialization).
No live recipe or approved runtime manifest exists in this candidate.
Required identities are explicit inputs, not placeholder zeros or guessed
package versions. Missing bytes/fields/digests deny.

- Independent binding: recipe_sha256, manifest_sha256, checkout, ancestor,
  workflow_blob, run_id, job_id, attempt. The workflow blob is the existing
  disabled pin. This binding is checked for equality, not authenticated here.
- Runtime manifest: existing supervisor schema 1 with files (bytes, sha256,
  mode), directories, host_tools, host_files and worker_roles. This is the
  expected manifest, not one accepted after self-generation.
- Recipe schema 1: kind alpha002-preview-provisioning, runner_image,
  runner_evidence, git_evidence, repository, packages, runtime, host, build,
  graphs, observer and limits. The code defines exact field sets.
- Pool: private flat directory, one regular single-link read-only file named
  by each independently pinned SHA-256. No extras. Source records carry bytes,
  sha256, origin, locator and package. Origin is ubuntu-member, runner-file,
  reviewed-config or observer-output; the permitted destination scopes differ.
  Ubuntu entries pin exact package version/architecture/official URL, archive,
  signed release/index/keyring, license and selection-evidence identities.
  Runner evidence binds exact image and selected resolved file identities.
  The future acquisition provider must actually verify signature/index/archive
  and selected member/installed-file correspondence and safe bounded extraction.
  This engine verifies the supplied pinned evidence bytes and member mapping,
  **not** Ubuntu signatures or archive membership by itself. It accepts
  selected regular bytes only, not archives as runtime destinations.
- Repository: exact checkout, distinct true ancestor, root tree, zlib runtime
  version and typed object payload inventory (bytes and SHA-256 per Git ID).
  The independent Git provider must authenticate the complete reachable
  inventory, collision-detecting Git identity checks, actual fetch and strict
  fsck. This layer checks both independent SHA-256 and typed Git IDs, commit
  ancestry, canonical tree records, exact object reachability and expanded
  checkout. It is not SHA1DC. It generates deterministic loose objects with
  pinned zlib version and expected compressed SHA-256, exact HEAD/config and
  empty refs/objects support directories, without running Git. Unsupported
  historical tree modes, noncanonical paths, object/file/edge bounds or
  mismatches deny rather than silently omitting history. The fixed source
  ancestor set extends the 24 original paths by the three provisioning
  modules and the integration contract. A later true descendant with identical required source is needed.
- Dependency graphs: worker, host, build; each has roots and nodes keyed by
  exact absolute path. Node fields are elf (observed structural ELF metadata
  or null), needed (each DT_NEEDED name mapped to a pinned dependency), and
  extra (reviewed interpreter/import/dlopen/plugin/config/helper edges).
  Actual ELF64 x86_64 loader and dynamic fields, relocatable header shape,
  required target paths, reachability and byte/edge ceilings are checked.
  These are static/declaration checks, not live loader-resolution or ABI
  proofs. Actual search rules, environment, dynamic accesses, startup code,
  library mapping, child commands and exact observer exports/call coverage
  remain mandatory independent provider checks.
- Observer: compiler, linker, pkg_config, argv, output and evidence; exact
  source and binary pins, fixed shared-object ABI, reviewed compiler/header/
  link input map, required headers and pkg-config inputs, hardening/link
  arguments and exact build evidence statement. No compiler invocation here;
  actual trusted build evidence must precede official preview approval.
- Runtime input records: exactly environment.json, closure.json,
  public-log-review.json, observer-build.json under inputs. The exact two font
  paths, isolated fontconfig template and candidate restrictive ImageMagick
  policy are checked. The policy bytes require independent review and actual
  effective-policy verification; the static bytes alone are not enforcement.
  Rights input equality is not consent. No ROM/installer/extra fonts are
  accepted as runtime input.

## Bounds and integration obligations

Existing worker limits remain untouched. Source review ceilings for the
provisioner are 1 GiB root, 24,000 files and 24,000 directories, 512 MiB raw Git
payloads, 24,000 Git objects, 200,000 Git edges, 4,096 nodes and 512 MiB in
each dependency graph, 65,536 graph edges, 128 MiB individual file, 1 GiB
pool and 2 GiB combined declared payload, 40,000 combined entry ceiling,
8 MiB each canonical JSON record, and 90 seconds seal deadline. Stage-time
prospective/free-floor checks use filesystem counters; actual block usage,
pre-acquisition floors, process/CPU/memory/transport caps and independent
cleanup watchdog must be enforced by the trusted outer provider, including
blocking calls and runner loss. The 480-second proposed whole-job envelope
is a review ceiling only, not approved time or measured feasibility.
No automatic retry, recovery of partial outputs or retained artifacts.

The tracer remains static-only, pending independently accepted equivalent
dynamic tracer and host-loader controls. There is no fabricated static tracer,
observer, package pin, public-log consent or approved manifest. Actual
availability and whole-job fit remain unproved. The disabled workflow and
public-workflow contract pin are unchanged. No control/Alpha build access
or ROM mutation is provided.

## Regression scope

The separate mandatory alpha002-provision-synthetic suite is additive.
Synthetic inputs include invented ELF/package/runner/observer evidence and
local temporary filesystem operations; the exact disabled workflow is
read as source data. Synthetic approval digests are never real authority.
No actual Git, network, sudo, package acquisition, compilation, namespace
or renderer is required by the definitions. Space counters are modeled.
The suite has not been executed for this detached candidate.

## Coherent successor — offline review boundary

The later source-only correction adds `alpha002_integration.py`. It does not
provide or authenticate a live provider. The supervisor, direct namespace
launcher, nested runtime admission and public provision entrypoint explicitly
deny live use. Existing workflow bytes, first-attempt restrictions, approval
manifests and production denials remain unchanged. Schema 1 is retained for
historical/synthetic predicates only. Schema 2 preview review binds the raw
recipe, raw manifest, true ancestor, provider proof index, bootstrap, resource
limits, maximum job duration and metadata review to the complete native
approval-comment digest. It validates the old plan/environment/rights and
supervisor source bindings and checks the serialized sealed-state ceiling.
The offline binding review result is not an execution credential. The old
terminal consumer rejects schema 2; it must not be used as fallback authority.

The proof index requires independently reviewed exact evidence bytes for
bootstrap and host startup, authenticated GitHub transport, collision-aware
Git transport/strict fsck, signed Ubuntu index and archive membership, runner
files, actual loader resolution, observer build, effective converter policy,
outer boundary, handoff, capture and cleanup protocols. The index and
individual hashes only verify supplied evidence identity, not its authenticity
or claims. No real evidence, pins, credentials, package installer, network
acquisition, compiler or authenticated pre-root bootstrap are supplied.
Static tracer gate remains mandatory.

The staging engine now checks the exact font mode 0644 (root ownership and
read-only worker mount remain mandatory); the legacy font tree check and its
1 MiB per-file cap are not relaxed. The compiler contract is one ordered
argument vector with fixed hardening options and include roots derived from
pinned headers. Actual compiler/linker/pkg-config/assembler, exact effective
include/library paths and reproducible ABI/build evidence still require review.
No extra options or response-file inputs. Graph roots are exact role roots;
the converter explicitly depends on the restrictive policy, which now includes
an indirect-path denial rule. Actual ImageMagick policy semantics must be
proved independently. Git and descriptor-relative path handling accept literal
plus and at signs only in bounded canonical paths, not arbitrary arguments.
Staging checks exact directory modes/devices/inodes, fail-closed traversal,
output/parent identity after writes and directory fsync. These checks do not
replace independent mount identity, exclusive ownership and a hard watchdog.
The authoritative required source set now includes all four provisioning and
integration modules in both ancestor consumers (28 paths); a separately
reviewed final source ancestor and distinct byte-identical descendant remain
necessary.

`review_handoff` checks matching independent root identity, manifest and
inventory/host digests and read-only mount evidence; no actual move, mount or
ownership transfer is implemented. Do not adopt a temporary directory outside
its owning context or retain the 90-second seal context through preview.
`TransportBudget` and `review_resources` enforce cumulative counters and
observed phase/cgroup/storage limits on supplied records. The existing
five-minute workflow ceiling is stricter than the proposed 480 seconds; the
actual authenticated job budget must be no greater than 300 seconds, with
20-second nested and 60-second outer cleanup reserves. No budget is granted
by this code. The existing preview memory/process/CPU/scratch restrictions
remain mandatory. Actual enclosing cgroup, quota, wire accounting and external
watchdog must cover all processes, copies and blocking calls. The legacy
cleanup no longer cancels the alarm before kill/unmount; cooperative alarms
are still insufficient and the live path stays denied.

`review_capture` checks independent supplied trace, producer/descriptor/inode
records, executable/mapped identities, report writer flags and held SVG,
opaque raster, grayscale and glyph-report bytes for both passes; checks the
existing sleep pixel contract and exact published bytes. It is not a recorder.
The old trace grammar cannot itself prove fork lineage, inherited stdout
descriptors, full loader closure or effective environment; a trusted
independent recorder must provide that proof and retain bytes before worker
deletion. The deliberately narrow accepted lineage/report shape may reject
real traces; no relaxation or fallback is authorized. The existing worker
does not yet supply independently captured evidence. The offline terminal
review requires complete resource absence, authenticated terminal job and
zero artifacts, exact three public output streams, approved metadata scope
and the combined 8 MiB bound. It does not publish a log or grant acceptance.
The actual root/pool/manifest/worker cleanup and failure consumption need an
independent bounded owner. Unknown runner loss or missing evidence denies.

All prior 100 test definitions remain; 25 focused additional synthetic
definitions extend the existing mandatory provisioning suite. Fixture-only
images, evidence, API objects and metrics are not actual runtime evidence.
No tests have been executed on this correction. The actual provider,
authenticated pre-root bootstrap, exclusive handoff, independent recorder,
hard enclosing enforcement and external cleanup watchdog remain unavailable
and hard-denied, pending independently reviewed implementation and evidence.
No activation, acquisition, compilation, rendering or ROM access.
