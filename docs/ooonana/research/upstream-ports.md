# Phase 1 — upstream bugs, community fixes and porting

Audit date: 2026-11-26. Source baseline: `557de93f404bec6b788cf4a4a58238478c3d0399`. Line references refer to this revision. Source paths are relative to repository root; use the [pinned tree](https://github.com/Ooonana/ooonana-kindle/tree/557de93f404bec6b788cf4a4a58238478c3d0399) to inspect them. Static review only; no build or device test performed by Team 1. Upstream reports are not independent verification.

Upstream main 1ff87b990ee4fbd4f5606364b552996f0c27d910. GitHub listings returned one release v0.1.0, 31 issue-list entries including three PRs, and three closed PRs. All three PRs (#12, #13, #26) returned merged=false. Reports below are upstream/community evidence, not Team 1 reproductions. Issue numbers link to upstream, not this fork.

## Bug triage

| Priority | Upstream evidence | Proposal / target |
| --- | --- | --- |
| P0 | [#36](https://github.com/hbyxabc/readom/issues/36), [#18](https://github.com/hbyxabc/readom/issues/18), [#19](https://github.com/hbyxabc/readom/issues/19): boot returns to library; #36 measured 1587 data extents, 684 after safe empty-template rearrangement. | FileMapFormat.h L24 1024 limit; preinit/TestFileMapper.h, installer/install/install.c; add preflight and ABI-safe capacity change. Never use empty-template repair on personal data. |
| P0 | [#29](https://github.com/hbyxabc/readom/issues/29), [PR13](https://github.com/hbyxabc/readom/pull/13): root remains writable; #36 reports Bridge update restored RO on one device. | helper.c L673; keep guard, improve diagnosis. Validate jailbreak-specific fix, not generic hotfix instructions. |
| P1 | [#4](https://github.com/hbyxabc/readom/issues/4) repeated quicken recompilation 70–75 s/app; [#5](https://github.com/hbyxabc/readom/issues/5) MTP timeout fixed by framework patch 0075, bootstat overhead remains. | patches/aosp-frameworks-base/, pw3.mk; compare actual chosen dexopt filter, retain system boot regression tests. |
| P1 | [#6](https://github.com/hbyxabc/readom/issues/6), [#15](https://github.com/hbyxabc/readom/issues/15), [#28](https://github.com/hbyxabc/readom/issues/28): idle message collision, unstable Wi-Fi, connectivity false-negative. | patches/aosp-frameworks-opt-net-wifi/0004-wifi-idle-timer-counts-awake-time-and-yields-to-the-screen.patch; patches/aosp-frameworks-base/0021-pw3-connectivity-check-server-defaults.patch; validate actual overlay endpoints, separate scanning from captive portal. |
| P1 | [#7](https://github.com/hbyxabc/readom/issues/7), [PR12](https://github.com/hbyxabc/readom/pull/12): recovery duration text; [#8](https://github.com/hbyxabc/readom/issues/8): launcher DB handover main-thread pause timeout. | preinit/PreInit.c, WeReadInstaller/HomeScreenCell.java and StatusActivity.java (review targets); test translated recovery and asynchronous lifecycle. |
| P1 | [#9](https://github.com/hbyxabc/readom/issues/9), [#11](https://github.com/hbyxabc/readom/issues/11), [#30](https://github.com/hbyxabc/readom/issues/30): false charger event, deep sleep not measured, charging LED. | health/fuelgauge and kernel PMIC patches; compare battery readings and actual current; tools/measure-sleep-power.sh. |
| P1 | [#1](https://github.com/hbyxabc/readom/issues/1) unexercised recovery branch; [#20](https://github.com/hbyxabc/readom/issues/20) low-flash mode request; [#23](https://github.com/hbyxabc/readom/issues/23) reader popup scrolling. | framebuffer.cpp recoverLocked, epdc/Panel.cpp; test injection and app-specific input/display tracing. |
| P2 | [#10](https://github.com/hbyxabc/readom/issues/10) log loss, [#14](https://github.com/hbyxabc/readom/issues/14) expanded dual-system device allocation error, [#17](https://github.com/hbyxabc/readom/issues/17) missing entry. | launcher and installer diagnostic classification; avoid assuming common root cause. |
| P2 | [#21](https://github.com/hbyxabc/readom/issues/21) sleep art, [#24](https://github.com/hbyxabc/readom/issues/24) data size, [#25](https://github.com/hbyxabc/readom/issues/25) restart UI, [#31](https://github.com/hbyxabc/readom/issues/31) native books. | Safe sleep image importer, explicit capacity/backup policy, restart action, read-only native document access first. |

docs/known-issues.en.md L12–60 documents rare EinkBro TTS crash (one initial observation, 0/8 deliberate repeats); do not prioritize broad framework exception handling without reproduction. docs/open-items.en.md L5–16 states upstream measurements are on one PW3, and tracks #4–9. Issue #2 is closed and concerns small display log/property changes; do not infer all historical defects fixed by closure alone.

## Model matrix

Derived from docs/design/porting-to-other-models.en.md L6–48; stock archive facts are upstream's measurements, not re-downloaded by Team 1.

| Model | Kernel | RAM | Status / priority |
| --- | --- | --- | --- |
| PW3 | 3.0.35 | 512 MB | Only official release target, 5.16.2.1.1. |
| Voyage | 3.0.35 | 512 MB | Best next port; #27 community boot, display, touch, Wi-Fi, PagePress. |
| Oasis 1 | 3.0.35 | 512 MB | #35 community boot; Wi-Fi/charge/identity still experimental. |
| PW2 / Kindle 7 | 3.0.35 | 256 MB | Major memory pressure; postpone. |
| Kindle 8 | 3.10.53 | 512 MB | Kernel/driver rebase. |
| Oasis 2 / PW4 / Kindle 10 / Oasis 3 | 4.1.15 | 512 MB | Different kernel group; newer backport baseline, substantial handoff/driver work. |
| PW5 | 4.9 | 512 MB | Separate kernel and device contract; not supported. |
| PW1 | 2.6.31 | 256 MB | Lowest priority; kernel and memory constraints. |

### Voyage evidence and gate

[PR26](https://github.com/hbyxabc/readom/pull/26) head da6191ea5c0f7fb4778e964226c4deb1df047244, closed unmerged, describes increasing extents 1024→8192 (large arrays moved off stack), PagePress/haptics and stock books. Reports 53 host passes, one failure, 22 not run; bootstrap repackage of upstream v0.1.0 rather than source-built AOSP. [#27](https://github.com/hbyxabc/readom/issues/27) acknowledges shared RW FAT and storage_ready bypass concerns, proposes model-specific isolation and read-only native access. Do not cherry-pick whole PR. Review independent changes; preserve preinit and init verification and rebuild all receipt consumers. Reproduce from pinned source, test PW3 no regression, and require documented port maintainer.

### Oasis 1 evidence and gate

[#35](https://github.com/hbyxabc/readom/issues/35) reports 2G/2G handoff, Broadcom dhd rather than PW3 ath6kl, Wi-Fi interface/driver validation mismatch, PMIC charging state mismatch and identity issues. Initial checklist says Wi-Fi works but later narrative says latest fix unverified; classify experimental. BoardConfig and boot/profile assumptions must be replaced per device; no public fork was supplied in report. Avoid copying stock private firmware into repo or changing stock partition labels as standard install.

### Port sequence

1. Acquire exact model/firmware identity and GPL source; compare kernel config, MMU mapping, stock function hashes, ATAGs, RAM and storage; read-only probes only.
2. New boot/profiles/<model>-<firmware>.json, config/models/<model>.config and device/amazon/<model>/; keep original PW3 checks. config/models/duet.config is present but not proof of a finished port.
3. Rebase necessary kernel patches, test QEMU negative paths and compile modules against exact ABI. Validate display waveform, frontlight, touch, Wi-Fi, USB, sleep and battery contracts independently.
4. Build complete AOSP image using own release keys, retain source provenance, check installer refusal on wrong model and stock recovery. Verify data safety and update migration. Only publish model support after physical acceptance; cloud builds alone are insufficient.
