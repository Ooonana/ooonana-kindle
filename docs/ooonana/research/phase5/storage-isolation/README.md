<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Detached storage-isolation research

These proposed assertions and canonical labels are not installed or selected
by any build. They intentionally conflict with broad inherited permissions
until a reviewed product-specific policy replacement exists. No production
allow rule, activation, recovery release, or property writer is changed.

Use the exact managed mapping identities from verified preinit and InitCheck,
not guessed major/minor values. Capture parent dev_t, partition range, live DM
UUID/table, size, read-only flags, mount st_dev, nonoverlapping extents and all
node identities (including ueventd links and vold-created nodes). A path label
alone cannot constrain mknod's device number. Enforce trusted device creation
and immutable mapping/backing access before measurement; deny unreviewed
post-handoff mutation. Preserve required vold, emulated storage, USB, ext4
userdata and report-area behavior. The canonical labels here are a proposal,
not an adequate standalone defense.

Review the complete expanded policy for generic node types, capabilities,
mount/remount, sysfs, kernel/module changes, creation/relabel and FD use.
Close unnecessary raw/control FDs before handoff; verify inherited, duplicated
and transferred descriptors plus actual operation-time kernel checks.
The static checker reports generic alias and FD pair counts as unresolved
research, not clearance. It checks selected ordinary AV assertions and exact
DM query xperms; no actual loaded-policy or kernel claim. Query permissions and
the vold userdata compatibility floor are provisional, not new grants.
The source review matches SETools 4.4.4 API. The existing InitCheck opens
DM control read-only; query identifiers are 0xfd07 and 0xfd0c. Existing
system verification needs BLKROGET (0x125e) and BLKGETSIZE64 (0x1272);
only that measured system verifier is admitted by the proposed ioctl
assertions. This is a compatibility floor, not a positive grant. InitCheck
requires getattr on the admitted block identities. Actual vendor kernel
operation-time xperm enforcement remains unverified.

Ordinary host CI runs the synthetic expanded-row tests. A conditional
ordinary CI step provisions distro-signed checkpolicy and SETools and
runs seven disposable compiled policy fixtures; no kernel policy is loaded.
Before any physical acceptance, test equivalent
positive userdata/report operations and query/read-only measurement, then
negative alternate node, stale table, raw FD, changed backing sector and
authority-loss cases using disposable synthetic storage, not a real Kindle.
Require approved digest, actual consumed parser inputs, kernel-loaded policy,
continuous protection and independent commissioning. Keep both recovery
release/consume gates false and production durable anchor required.
