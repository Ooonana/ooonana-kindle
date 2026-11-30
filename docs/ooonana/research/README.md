# Phase 1 — source audit index

> **HQ checkpoint, 2026-11-30:** This index is a dated initial audit, not the current engineering inventory. The baseline tree/counts and line anchors below are deliberately retained. Integrated CI and all seven SDK compile targets are accepted; authenticated native inputs, kernel/platform enforcement, historic privacy attribution, private denylist and redistribution clearance remain outstanding. Current repository visibility is public. See [current HQ status](../STATUS.md).

Audit date: 2026-11-26. Source baseline: `557de93f404bec6b788cf4a4a58238478c3d0399`. Line references refer to this revision. Source paths are relative to repository root; use the [pinned tree](https://github.com/Ooonana/ooonana-kindle/tree/557de93f404bec6b788cf4a4a58238478c3d0399) to inspect them. Static review only; no build or device test performed by Team 1. Upstream reports are not independent verification.

## Scope and status

This is a repository-wide inventory and targeted technical audit, not a complete line-by-line security review. The private fork has 955 tracked blobs; the upstream main snapshot 1ff87b990ee4fbd4f5606364b552996f0c27d910 has 954. Comparing path and blob SHA found zero modified or missing upstream files and one fork-only file, .github/workflows/cloud-diagnostics.yml. Git tree response was not truncated. No functional OS code is changed in this branch.

- [Source inventory](source-inventory.md): every baseline blob, size and SHA.
- [Boot and storage](boot-storage.md): boot handoff, installer, recovery.
- [Android, display and hardware](android-display-hardware.md): architecture, refresh, drivers and customization.
- [Security and release](security-release.md): threat model, limitations and release gates.
- [Upstream and ports](upstream-ports.md): bug triage, community fixes and device feasibility.

## HQ decisions requested

| Priority | Work | Acceptance criterion |
| --- | --- | --- |
| P0 | Installer fragmentation | Read-only extent diagnostics before handoff; fragmented images refused safely with actual counts; recovery preserves user data; test receipt ABI end-to-end. |
| P0 | Reproducible private cloud build | Pin AOSP and kernel inputs, reproduce baseline, generate signed artifact receipts; do not distribute stock proprietary files. |
| P0 | Legacy security | Establish kernel/AOSP/WebView patch ledger, verify production keys and storage boundaries before distributing. |
| P1 | English-first product | Change locale ordering and only necessary brand/UI resources; preserve device identity and boot image compatibility where feasible. |
| P1 | E Ink control UI | Expose safe policy profiles, benchmark ghosting and latency, retain default policy. |
| P1 | Wi-Fi and suspend | Reproduce #6/#15/#28, test roaming/connectivity/USB and measure deep sleep. |
| P2 | Voyage port | Isolate model-specific data; independently reproduce source-built artifact and retain storage checks. |
| P2 | Oasis 1 | Separate Wi-Fi, PMIC and mapping contracts; require hardware maintainer. |

## Audit boundaries

Full kernel and AOSP source trees are external build inputs, not vendored here. Binary font/dictionary/APK contents, external source archives, CVE backport completeness, branch protection enforcement, and actual hardware behavior have not been verified. Source paths found by inventory alone are marked as review targets rather than proven behavior. The issue and PR listing was retrieved from upstream; community patches remain unmerged and untested by this team. No local computer was used. Do not merge without HQ approval.

## HQ milestone 01 / zero-budget follow-up

- [Lightweight development strategy](zero-budget-development.md): ranked build lanes and runner evidence, no external VM assumption.
- [Fragmentation regression plan](fragmentation-regression-plan.md): failure handling, data preservation, stock root guards and proposed tests.
- [Security backport ledger](security-backport-ledger.md): prioritized source/provenance and release gates.

Historical host CI run 45838043450: 52 passed, 0 failed, 21 not run. New documents are static research, not proof of compiled or installed Android. See HQ issue #3; no merge approval.

## HQ correction — Phases 1–3 only

[Baseline offline acceptance and dependency audit](baseline-offline-acceptance.md) and [executable metadata audit](audit-baseline.cjs). Earlier branding/localization/E Ink recommendations are deferred; #5 is Phase 5. Reference reuse is allowed with honest provenance, no functional changes or physical installation approval.
