<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->

<h1 align="center">Ooonana Kindle</h1>
<p align="center"><strong>A new life for your Kindle.</strong></p>
<p align="center">An independent, English-first Android distribution for E Ink readers, based on Readom.</p>
<p align="center">
  <a href="#development-roadmap">Roadmap</a> ·
  <a href="#release-plan">Releases</a> ·
  <a href="#installation-and-recovery">Installation</a> ·
  <a href="#development-teams">Teams</a> ·
  <a href="https://github.com/Ooonana/ooonana-kindle/actions">CI</a> ·
  <a href="https://github.com/Ooonana/ooonana-kindle/issues">Issues</a>
</p>

> [!IMPORTANT]
> **Pre-release development. No Ooonana Kindle installation package is approved or published.**
> Independent software workstreams are prepared across Phases 4–8; current execution is limited to explicitly reviewed stages. Physical Kindle testing remains deferred until the integrated PW3 candidate is ready and separately authorized.

## Vision

Ooonana Kindle builds on [Readom](https://github.com/hbyxabc/readom) to make Android on Kindle more accessible, customizable and comfortable for English-speaking users. Our priorities are an E Ink-friendly interface, flexible reading and app choices, refresh controls, performance, safety and reliable offline installation.

The original Kindle operating system and recovery path must remain intact. This independent derivative is not an official Amazon, Google or Readom release. Upstream features and hardware measurements are not independently verified Ooonana features.

## Target specifications

| Component | Initial target |
| --- | --- |
| Device | Kindle Paperwhite 3 (7th generation, 2015) |
| Stock firmware | 5.16.2.1.1 |
| Android | AOSP 8.1.0_r81, API 27 |
| Architecture | ARMv7-A / 32-bit ARM, Cortex-A9 |
| Kernel | Amazon Linux 3.0.35 with Readom patches |
| Device memory | 512 MiB; lightweight software-rendered UI |
| Language | English first |
| Installation | Offline, from Kindle library |
| Stock Kindle OS | Preserved; no planned repartitioning or bootloader replacement |
| Root | Optional development access; production protections preserved |
| Google services | Not included by default |
| Future device | Paperwhite 4; Voyage and Oasis 1 also research candidates |
| Development | GitHub only (public repository and standard hosted Actions), strict $0 budget |

## Current status

**HQ evidence snapshot: 2026-12-03.** Accepted engineering main: `284121a04bf19048afc4c210a62a1aaf9138fb67`. [Integrated CI 47071081613](https://github.com/Ooonana/ooonana-kindle/actions/runs/47071081613/job/144130360909) passed (61 suites, 0 failed, 21 environment-dependent suites not run). The offline provisioner, supervisor and corrected inactive provider are integrated; all four mandatory Alpha 002 suites passed. Seven selected API27 SDK targets and reference-derived Alpha 001 packaging are verified. Alpha 002 artwork appearance is approved, but official preview remains disabled. [PR #51](https://github.com/Ooonana/ooonana-kindle/pull/51) failed general CI; the correction was independently reviewed and integrated through [PR #52](https://github.com/Ooonana/ooonana-kindle/pull/52), retaining original failure evidence. Actual acquisition and runtime integration remain blocked. No production ROM, signing, device installation or hardware acceptance is approved. Product delivery and native reproduction are distinct tracks. See [HQ engineering status and evidence](docs/ooonana/STATUS.md) for the current checkpoint and exact remaining gates.

| Workstream | Status and evidence |
| --- | --- |
| Foundation | Repository and hosted CI established. GitHub reports this repository as public at this snapshot; do not publish private device data or credentials. |
| Research | Source audits and targeted privacy, policy, storage and recovery research accepted within their stated scopes. Native enforcement and redistribution clearance remain open. |
| Infrastructure | [Accepted integrated CI](https://github.com/Ooonana/ooonana-kindle/actions/runs/47071081613): 61 passed, 0 failed, 21 not run; Scanner95 passed. Standalone ARM unpacker [passed](https://github.com/Ooonana/ooonana-kindle/actions/runs/45842181247) independently. Provider acquisition remains disabled. |
| Baseline | [Reference image lab](https://github.com/Ooonana/ooonana-kindle/actions/runs/45840035255) and [reference control](https://github.com/Ooonana/ooonana-kindle/actions/runs/46116902963) verified; these reuse upstream Android/kernel bytes, not a complete independent source build. |
| Offline package | [Byte-identical upstream package](https://github.com/Ooonana/ooonana-kindle/actions/runs/45842075128) and [Alpha 001 reference-derived packaging](https://github.com/Ooonana/ooonana-kindle/actions/runs/46117325045) passed; Alpha 002 remains source-only, with official rendering and packaging not authorized. No production package retained or released. |
| SDK compilation | Seven accepted targets: E Ink Center, English keyboard, launcher, Reader Hub, performance endpoint, E Ink backend and platform broker. [Trial011](https://github.com/Ooonana/ooonana-kindle/actions/runs/46425267187) compiled 16 Java sources into 55 classes, with no retained artifacts. |
| Kernel / Android platform | R0–R5 evidence gates remain open. Authentic stock inputs, port toolchain/configuration, native compilation, matching Oreo modules and target enforcement are not established. Full AOSP sync is deferred. |
| Hardware and release | Physical PW3 acceptance, recovery, production signing, deployment, runtime tuning and release are not authorized. |

Historical evidence remains in the original commits and engineering records. Current decisions are tracked in [HQ issue #6](https://github.com/Ooonana/ooonana-kindle/issues/6) and [security issue #5](https://github.com/Ooonana/ooonana-kindle/issues/5).

### Zero-budget build strategy

Our earlier measured standard GitHub-hosted runner has 2 vCPU, 7.7 GiB RAM and roughly 13 GiB free storage before cleanup. Upstream allocates 160 GiB to its build VM; that is not a measured minimum. Full AOSP compilation is not yet demonstrated feasible on our verified resources. Actual billing and current runner capacity require independent confirmation before discretionary work.

1. Pin Readom v0.1.0 reference assets and verify the exact bytes.
2. Compile the kernel, ARM unpacker and other components independently where possible.
3. Establish byte-identical, reproducible offline packaging of the original upstream baseline.
4. Verify package integrity and establish a reproducible software baseline before Ooonana-specific modifications. Defer physical device testing until the integrated candidate is ready.
5. Develop individual components and safely regenerate package metadata for future modifications.
6. Return to complete AOSP source compilation when sufficient free resources become available.

A reference package is not an independently compiled OS. Never fabricate upstream build receipts, assume upstream private signing keys are available, or bypass integrity checks. Preserve binary provenance and licensing.

## Architecture

```mermaid
flowchart TD
    A["Stock Kindle OS / library scriptlet"] --> B["Compatibility and integrity checks"]
    B --> C["Kernel handoff"]
    C --> D["Patched Linux 3.0.35"]
    D --> E["Verified system.img and data.img mappings"]
    E --> F["Android 8.1 / PW3 device layer"]
    F --> G["E Ink rendering, hardware services, apps"]
    F --> H["Restart to stock Kindle OS"]
```

| Source path | Purpose |
| --- | --- |
| [boot/](boot/) | Boot entry, handoff, initramfs |
| [config/](config/) | Kernel configuration and pinned AOSP manifest |
| [device/amazon/pw3/](device/amazon/pw3/) | Device implementation, display pipeline, hardware and product settings |
| [patches/](patches/) | Linux and AOSP patch series |
| [installer/](installer/) | Offline payload, installer and unpacker |
| [tools/](tools/) | Build, verification and testing utilities |
| [source-lock.json](source-lock.json) | Pinned external build inputs |
| [docs/](docs/) | Upstream technical and user documentation |

The inherited design reads device-specific proprietary waveform/calibration data from the owner's own device; such data must not be bundled or published.

## Development roadmap

The original eleven-phase roadmap remains authoritative. A checked item denotes a verified milestone, not merely work written. Unchecked items may have partial implementations or research already submitted. Detailed task breakdowns are planning targets. HQ authorized isolated software workstreams across Phases 4–8. The seven selected SDK compile targets are accepted, but release integration still follows the original milestone order and requires separate HQ approval. Automated checks and safety/integrity design gates remain active throughout. Physical tests remain unchecked until actually performed.

<details open>
<summary><strong>Phase 0 — Project foundation</strong> — Mostly complete</summary>

- [x] Establish GitHub repository (initially private; currently public)
- [x] Import Readom with upstream history
- [x] Verify GitHub connector permissions
- [x] Create cloud diagnostic workflow
- [x] Verify first GitHub Actions execution
- [ ] Establish development and release branch policy (team branches exist)
- [ ] Complete upstream attribution and licensing review

</details>

<details open>
<summary><strong>Phase 1 — Source audit</strong> — Initial audit submitted; final review pending</summary>

- [ ] Audit kernel and kernel handoff
- [ ] Audit Android framework patches
- [ ] Audit installation and update mechanisms
- [ ] Audit E Ink driver and display pipeline
- [ ] Audit Wi-Fi, battery, USB and sleep drivers
- [ ] Review security and permissions
- [ ] Investigate upstream issues and community fixes
- [ ] Identify every Readom-specific dependency

</details>

<details open>
<summary><strong>Phase 2 — Cloud build infrastructure</strong> — Active</summary>

- [x] Measure runner disk, RAM and CPU
- [ ] Validate native x86-64 Linux build adaptations
- [ ] Prepare pinned toolchains and dependencies
- [ ] Optimize AOSP synchronization and measure disk reclamation
- [ ] Verify kernel build workflow
- [ ] Establish Android system build workflow (full build deferred)
- [x] Establish application build workflow (seven selected SDK targets compiled; platform integration pending)
- [ ] Verify installer and unpacker build workflow (standalone ARM unpacker passed; complete installer build pending)
- [ ] Validate caching and artifact reuse
- [ ] Implement verified offline release packaging and provenance
- [ ] Establish independent release signing keys securely
- [ ] Verify complete cloud-only source build (long-term)

</details>

<details open>
<summary><strong>Phase 3 — Reproduce the upstream system</strong> — Active</summary>

- [x] Pin baseline inputs and independently verify upstream release bytes
- [ ] Independently compile and verify kernel and installer components
- [ ] Establish reproducible system image path; distinguish reference reuse from source reproduction
- [x] Verify byte-identical upstream offline package
- [ ] Verify package integrity, boot bindings and signing compatibility
- [ ] Test installation, Android boot, return to stock and recovery on PW3
- [ ] Record baseline hardware behavior and performance

</details>

<details>
<summary><strong>Phase 4 — Ooonana Kindle branding and English</strong> — v0.1.0 Alpha</summary>

- [ ] Make English the default language
- [ ] Translate remaining visible Chinese strings
- [ ] Define Ooonana name, icons and visual identity
- [ ] Update product-facing names without breaking device compatibility
- [ ] Create boot artwork and sleep screens
- [ ] Provide English keyboard and language options
- [ ] Review China-specific app defaults and dependencies
- [ ] Localize launcher, settings and search defaults
- [ ] Update installer names and matching metadata
- [ ] Test localization, signatures and upgrade behavior

</details>

<details>
<summary><strong>Phase 5 — E Ink control center</strong> — v0.2.0 Alpha; parallel development authorized</summary>

- [ ] Audit runtime display controls and authorization
- [ ] Create E Ink Center app with monochrome UI
- [ ] Provide Quality, Balanced, Fast and eligible A2 presets
- [ ] Provide manual full-screen refresh and Quick Settings shortcut
- [ ] Expose ghosting cleanup interval and automatic cleanup
- [ ] Expose contrast, grayscale and dithering settings
- [ ] Integrate frontlight controls
- [ ] Implement automatic scrolling acceleration where supported
- [ ] Implement per-app display profiles
- [ ] Validate waveforms, ghosting, latency, persistence and safe reset on hardware

</details>

<details>
<summary><strong>Phase 6 — Android interface and apps</strong> — v0.3.0 Alpha</summary>

- [ ] Improve lightweight launcher and home screen
- [ ] Customize navigation and app drawer
- [ ] Improve E Ink-friendly reading experience
- [ ] Review browser and file manager
- [ ] Establish app compatibility list and optional installation flow
- [ ] Improve keyboard and text entry
- [ ] Improve notification and Quick Settings usability
- [ ] Add accessible monochrome themes and font controls
- [ ] Add customizable wallpaper and sleep screens
- [ ] Evaluate safe access to stock Kindle documents
- [ ] Test app startup, memory and responsiveness

</details>

<details>
<summary><strong>Phase 7 — Performance, stability and security</strong> — v0.4.0 Beta</summary>

- [ ] Establish boot and app launch benchmarks
- [ ] Optimize memory and background processes
- [ ] Evaluate ART compilation/storage tradeoffs
- [ ] Improve Wi-Fi stability
- [ ] Optimize sleep, wake and standby battery drain
- [ ] Validate frontlight, cover and power management
- [ ] Improve display responsiveness without excess ghosting
- [ ] Audit kernel and Android security backports
- [ ] Review WebView and app security compatibility
- [ ] Verify SELinux, USB debugging, signing and data isolation
- [ ] Run regression and long-duration hardware tests

</details>

<details>
<summary><strong>Phase 8 — Installer, updates and recovery</strong> — Beta/stable</summary>

- [ ] Finish branded offline installer
- [ ] Validate model, firmware, battery and space checks
- [ ] Validate SHA-256, boot bindings and package metadata
- [ ] Improve fragmentation diagnostics and safe failure handling
- [ ] Test interrupted installation recovery
- [ ] Verify data-preserving upgrades
- [ ] Verify migration from Readom and signing compatibility
- [ ] Document backup, rollback and Android reset
- [ ] Verify stock return, uninstallation and jailbreak preservation
- [ ] Validate release artifacts and recovery on real hardware

</details>

<details>
<summary><strong>Phase 9 — Additional Kindle models</strong> — Future</summary>

- [ ] Separate common and model-specific code
- [ ] Investigate Voyage and Oasis 1 community work
- [ ] Investigate Paperwhite 4 kernel and handoff
- [ ] Audit each target's display, touch, frontlight and power drivers
- [ ] Implement model-specific firmware checks and boot profiles
- [ ] Build and verify model-specific artifacts
- [ ] Obtain physical testing and a maintainer for each device
- [ ] Publish evidence-based device support matrix

</details>

<details>
<summary><strong>Phase 10 — Releases and maintenance</strong> — Ongoing</summary>

- [ ] Establish release tags, changelogs and version policy
- [ ] Publish approved artifacts and checksums after privacy and licensing clearance
- [ ] Preserve source, licensing and corresponding-source obligations
- [ ] Document supported devices, known issues and installation
- [ ] Maintain regression tests and CI
- [ ] Triage bugs and upstream changes
- [ ] Maintain security advisories and signing-key lifecycle
- [ ] Retest each supported device before stable releases

</details>

### E Ink Center (compiled candidates; runtime pending)

Phase 5 is based on Readom's existing `debug.pw3.epdc.*` runtime display properties. Quality/balanced/fast profiles, eligible A2, contrast, dithering, frontlight, ghosting management and per-app settings remain hardware acceptance goals. Client, backend and broker SDK compilation passed; the backend and production authority remain disabled. Authorized USB ADB is a promising testing method, but production shell/app permissions and compositor-coordinated full refresh still require verification. Maintain SELinux and USB authentication. See [active issue #5](https://github.com/Ooonana/ooonana-kindle/issues/5).

### Development and testing gates

**Owner direction (2026-11-26): GitHub-only development and deferred physical testing.** All development, compilation, automated verification, integration and packaging must use the repository and standard GitHub-hosted Actions within the included $0 budget. No Local Coder, local compilation or external cloud workers. Preserve the original release sequence; HQ may authorize independent software workstreams in parallel without physical testing; preserve separate reproducible milestone candidates and run automated tests throughout. Physical Kindle installation, boot, display, power, recovery and migration tests are deferred until the integrated initial PW3 feature set and test packages are ready, and require separate owner authorization. No hardware-dependent claim, stable release or device compatibility approval before actual acceptance. Investigate hardware-dependent unknowns now; report any blockers that cannot be resolved without a device or a full source build. Do not bypass integrity or security checks. Full AOSP reproduction remains a long-term objective subject to resource feasibility. Issue #5 is now active for Team 5, separate from Phase 4 (#6). Keep Phase 9 other models as a separate future track, subject to access to hardware.

## Release plan

Version numbers are provisional. No Ooonana release is approved yet.

| Version | Goal | Status |
| --- | --- | --- |
| v0.0.1 | Software-ready unchanged Readom-based baseline, allowing verified upstream binary reuse; hardware acceptance deferred | Reference packaging verified; hardware pending |
| v0.1.0 Alpha | English, Ooonana branding, offline installation | Alpha 001 reference-derived package verified; Alpha 002 inactive provider integrated and CI passed; operational corrections and preview/control/package pending |
| v0.2.0 Alpha | Advanced E Ink controls | Client, backend and broker SDK compilation passed; platform/hardware pending |
| v0.3.0 Alpha | Launcher, apps and customization | Launcher and Reader Hub compiled; integration pending |
| v0.4.0 Beta | Performance, battery, stability and recovery | Diagnostic endpoint compiled; recovery and hardware pending |
| v1.0.0 | First stable PW3 release | Planned |
| v1.x | Additional Kindle models, including future PW4 work | Planned |

Full source reproduction was the original v0.0.1 goal. It is deferred, not abandoned. Any reference-derived baseline must be explicitly identified as such.

## Installation and recovery

**These are upstream-based requirements and the planned Ooonana flow, not instructions to install a nonexistent Ooonana release.** Only PW3 with matching firmware is in scope. PW4 is not supported.

| Requirement | Upstream reference |
| --- | --- |
| Device | Paperwhite 3, 7th generation |
| Firmware | 5.16.2.1.1 |
| Jailbreak | Required; working library scriptlets via sh_integration |
| Kindle free storage | At least 2.6 GB |
| Battery | Above 40% or on charger |
| USB cable | Initial file transfer |
| Kindle internet | Not required for offline install |

For original Readom, see [installation instructions](docs/install.en.md), [known issues](docs/known-issues.en.md), the [official upstream release](https://github.com/hbyxabc/readom/releases/tag/v0.1.0) and [KindleModding jailbreak guidance](https://kindlemodding.org/jailbreaking/). Back up personal documents and jailbreak-related files before experimenting.

### Current baseline packaging target

```text
Readom-v0.1.0-upstream-reference-offline.zip
  documents/
    Readom.sh
    readom-system-v0.1.0.img.zst
  SHA256SUMS
  PROVENANCE.json
  README.txt
```

The two original installation files total 198,660,161 bytes (about 199 MB). Preserve exact filenames and bytes; recompressing the payload breaks the original launcher's expected hash. Archive reproducibility passed in CI (198,662,244 bytes); retention and hardware acceptance remain pending.

### Future branded package (proposed)

- `Ooonana-Kindle.sh` — installer and boot entry.
- `ooonana-kindle-system-v0.1.0.img.zst` — matching compressed system.
- `SHA256SUMS`, release notes, provenance and licensing materials.

These names are proposed, not existing assets. No Ooonana release has been approved. Any future artifact delivery must pass owner, privacy and licensing review; offline installation is the default. Never embed GitHub tokens in the launcher.

Once an approved matching package exists, verify checksums, copy launcher and payload to the Kindle's `documents/` folder, safely eject and unplug, launch from the library, allow verification/extraction to complete, and start Android. Upstream reports approximately 15–18 minutes for initial installation, 3 minutes for starting Android and 5 minutes for updates. Ooonana has not measured these.

### Recovery

Keep the stock OS, bootloader, partition layout and library intact. The upstream restart-to-Kindle option and forced restart for a frozen device are documented in the installation guide. Preserve compatible user data during upgrades; never silently delete personal data. Removing the Android data image removes Android applications and their data. Readom-to-Ooonana migration must be tested separately because signing identity may differ.

### Hardware acceptance checklist

No Ooonana physical hardware tests are confirmed as passed. The owner wants one integrated physical testing campaign after the initial PW3 distribution, features, installer, update and recovery packages are prepared. Test the preserved baseline first, then progressively test later candidates. Do not declare a stable release until hardware acceptance succeeds.

- [ ] Install from stock Kindle OS
- [ ] Return to stock Kindle OS
- [ ] Android cold boot
- [ ] Touchscreen accuracy
- [ ] Frontlight adjustment
- [ ] Baseline E Ink refresh behavior (new modes in Phase 5)
- [ ] Ghosting after repeated page turns
- [ ] Wi-Fi connection and reconnection
- [ ] USB file transfer and authorized debugging
- [ ] APK installation and removal
- [ ] Sleep and wake
- [ ] Magnetic cover detection
- [ ] Overnight battery drain
- [ ] Low-battery shutdown
- [ ] Interrupted installation recovery
- [ ] Data-preserving system upgrade
- [ ] Uninstallation
- [ ] Stock Kindle reading and jailbreak still working

## Development teams

| Team | Responsibility | Current review / state |
| --- | --- | --- |
| HQ | Roadmap, acceptance, integration, cost and safety gates | [Issue #6](https://github.com/Ooonana/ooonana-kindle/issues/6) · [HQ engineering status and evidence](docs/ooonana/STATUS.md) |
| Team 1 — Research & security | Provenance, permissions, kernel enforcement, privacy | [PR #16](https://github.com/Ooonana/ooonana-kindle/pull/16), [PR #41](https://github.com/Ooonana/ooonana-kindle/pull/41) · Provider and framing reviews complete; standby pending the next specific review |
| Team 2 — Build infrastructure | Hosted tooling, receipts, acquisition feasibility and packaging | [PR #46](https://github.com/Ooonana/ooonana-kindle/pull/46) merged; [PR #40](https://github.com/Ooonana/ooonana-kindle/pull/40) inactive · inactive provider integrated; documentation reconciliation and subsequent operational corrections pending |
| Team 3 — ROM engineering | Platform, boot, display transport and kernel integration | [PR #14](https://github.com/Ooonana/ooonana-kindle/pull/14), [PR #18](https://github.com/Ooonana/ooonana-kindle/pull/18), [PR #31](https://github.com/Ooonana/ooonana-kindle/pull/31) frozen; [PR #47](https://github.com/Ooonana/ooonana-kindle/pull/47) and [PR #50](https://github.com/Ooonana/ooonana-kindle/pull/50) merged; provider-consumer coordination delivered, runtime integration pending |
| Team 4 — Branding | English localization, artwork and installer geometry | [PR #15](https://github.com/Ooonana/ooonana-kindle/pull/15), [PR #29](https://github.com/Ooonana/ooonana-kindle/pull/29) frozen; owner-selected default sleep design approved; standby |
| Team 5 — E Ink | Client, disabled backend and canonical transport | [PR #17](https://github.com/Ooonana/ooonana-kindle/pull/17) · standby |
| Team 6 — Launcher | Monochrome launcher and home-screen integration | [PR #24](https://github.com/Ooonana/ooonana-kindle/pull/24) · standby |
| Team 7 — Reading and apps | Reader Hub, catalog and utilities | [PR #25](https://github.com/Ooonana/ooonana-kindle/pull/25) · standby |
| Team 8 — Performance | Diagnostics, evidence integrity and reversible tuning plans | [PR #27](https://github.com/Ooonana/ooonana-kindle/pull/27) · standby, tuning disabled |
| Team 9 — Installer & recovery | Offline validation, migration and recovery | [PR #26](https://github.com/Ooonana/ooonana-kindle/pull/26) · standby |
| Team 10 — Portability | Research on other Kindle models | [PR #28](https://github.com/Ooonana/ooonana-kindle/pull/28) · deferred; PW3 only |

Current instructions: [baseline #3](https://github.com/Ooonana/ooonana-kindle/issues/3), [HQ #6](https://github.com/Ooonana/ooonana-kindle/issues/6), [security/E Ink #5](https://github.com/Ooonana/ooonana-kindle/issues/5). All existing draft heads remain frozen. SDK completion does not authorize native acquisition or production integration.

### Development rules

- Strict $0 budget. No paid resources, payment methods or assumed student benefits.
- Repository visibility is controlled by the owner; treat tracked content and CI logs as public. All development and compilation use GitHub and GitHub Actions only. No external workers, Local Coder or local compilation. The owner may separately authorize final physical testing and package transfer.
- Expensive builds require explicit authorization and confirmed spending protection. Minimize redundant CI and artifact storage.
- Separate branches, no unauthorized team merges to main.
- Preserve baseline behavior until software acceptance; follow the phase order. Retain distinct versioned candidates and evidence. Hardware acceptance remains a separate final gate.
- Report commits, PASS/FAIL/SKIP, provenance and blockers; no claims of unverified builds.
- Do not commit keys, tokens, personal files or proprietary device-specific assets.
- Preserve integrity checks, stock storage protections, authenticated USB debugging, SELinux and recovery.
- Preserve history, attribution and licensing. Never label unverified builds stable.

## Resources and attribution

| Resource | Link |
| --- | --- |
| Original Readom project | [hbyxabc/readom](https://github.com/hbyxabc/readom) · [readom.app](https://readom.app/) |
| Original upstream README | [English snapshot](https://github.com/Ooonana/ooonana-kindle/blob/1ff87b990ee4fbd4f5606364b552996f0c27d910/README.en.md) · [中文 snapshot](https://github.com/Ooonana/ooonana-kindle/blob/1ff87b990ee4fbd4f5606364b552996f0c27d910/README.md) |
| Build and contribution guide | [CONTRIBUTING.en.md](CONTRIBUTING.en.md) |
| Installation | [docs/install.en.md](docs/install.en.md) |
| Design records | [docs/](docs/) |
| Changelog (upstream) | [CHANGELOG.en.md](CHANGELOG.en.md) |
| Security | [SECURITY.en.md](SECURITY.en.md) |
| Project tracking | [Issues](https://github.com/Ooonana/ooonana-kindle/issues) · [Pull requests](https://github.com/Ooonana/ooonana-kindle/pulls) · [Actions](https://github.com/Ooonana/ooonana-kindle/actions) · [Releases](https://github.com/Ooonana/ooonana-kindle/releases) |

Imported upstream revision: `1ff87b990ee4fbd4f5606364b552996f0c27d910`. Reference Readom v0.1.0 commit: `3d22a5f2f200cfe7c35f076b2438802a4f86f727`. Pin the exact commit and asset hashes rather than trusting a mutable tag.

## License and credits

Ooonana Kindle is a derivative of Readom by [hbyxabc](https://github.com/hbyxabc) and contributors. Full credit to the Readom, AOSP, Linux, EinkBro, Chromium, KindleModding and other upstream communities. The original Readom documentation and history are retained, and inherited branding/artwork remains upstream material; new Ooonana assets have separate review and integration gates.

Project code and documentation generally use Apache-2.0; Linux kernel, kernel patches and much of the boot chain use GPL-2.0-only. Individual files and third-party components retain their respective licenses. Consult [LICENSE](LICENSE), [LICENSES/](LICENSES/), [REUSE.toml](REUSE.toml) and [THIRD_PARTY.md](THIRD_PARTY.md) for authoritative per-file information and obligations. Keep required notices and corresponding source with distributions. Repository visibility does not remove licensing responsibilities.

Android 8.1 and Linux 3.0.35 are legacy software. Existing security backports do not establish modern security support. This project is experimental and unaffiliated with Amazon, Google or Tencent.
<!-- English-first project: README.en.md mirrors README.md. Keep both in sync; original Readom READMEs are linked in Resources and preserved in Git history. -->
