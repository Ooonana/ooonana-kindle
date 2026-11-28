<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Phase 9 model portability: research-only contract

Issue #23; frozen parent `0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba`. Priority PW4, Voyage, Oasis 1. PW3 remains the sole initial release target; no new device builds or installation support are enabled. No Ooonana physical or kernel build was performed in this phase. Historical builds are evidence, not current reproducibility.

## Run the offline validator

```sh
python3 tools/portability/validate.py lint
python3 tools/portability/validate.py check observation.json
python3 tools/portability/test_profiles.py
```

An observation is manually transcribed from authorized, read-only evidence; this tool never probes a device or reads stock storage. Example synthetic fixture:

```json
{"model":"pw3","firmware":"5.16.2.1.1","kernel_release":"3.0.35-lab126","stock_version":"#8 PREEMPT Tue Aug 1 12:49:59 UTC 2023","machine":4091}
```

| Exit | Interpretation |
| --- | --- |
| 0 | Registry structurally valid, or supplied PW3 tuple matches pinned reference; **not** identity attestation |
| 1 | Malformed input/registry, unknown model or mismatch |
| 2 | Experimental hold or incomplete PW3 identity |

All valid reports have build_authorized=false, installation_authorized=false, identity_attested=false. No release consumer may treat a zero exit as permission to install. Labels, shared machine IDs, shared kernel version and panel size are not reliable model identity. Existing PW3 devicedata/installer/handoff checks remain authoritative and unchanged. No force flag, wildcard firmware, alias or fallback. The registry is a reviewed source file, not a signed trust store. Inputs accept only the five named observation fields; no serial, MAC, account, waveform or firmware binaries. Experimental version matching only classifies research candidates; their exact stock release, version and machine IDs are intentionally null. Future changes require a separate reviewed evidence update, not editing input to pass.

## Evidence and compatibility matrix

Source keys and exact immutable repository URLs are in the JSON registry. **S** = frozen source documentation or code; **H** = historical upstream build report, not independently rerun; **C** = community claim, not acceptance; **U** = unknown. Firmware is the research version, not a confirmed usable jailbreak or installation range.

| Area | PW3 | PW4 | Voyage | Oasis 1 |
| --- | --- | --- | --- | --- |
| Kernel/firmware (S) | 3.0.35 / 5.16.2.1.1 | 4.1.15 / 5.18.1.1.1 | 3.0.35 / 5.13.6 | 3.0.35 / 5.16.2.1.1 |
| CPU / SoC (S) | A9 / i.MX6SL | A7 / i.MX7D group description; verify board | Wario family i.MX6SL; exact CPU U | i.MX6SL; exact CPU U in registry |
| RAM / panel (S) | 512 MiB / 1072x1448 | same | same | same |
| Storage (S/U) | 4 GB | 8/32 GB reported; verify units and SKU | U | U |
| Defconfig / VM split (S) | wario / 3G/1G | U / U | wario / 3G/1G | duet / 2G/2G |
| Board ID, stock kernel build | pinned PW3 profile; runtime still required | U | U | U (community claim not adopted) |
| EPDC / waveform | mxc_epdc, device-owned waveform (S) | ioctl, rotation, waveform U | independent panel/ABI U | E60/mxcepdcfb reported (C); exact ABI U |
| Touch / cover | Cypress / Wario Hall code (S) | controller, IRQ, cover U | touch and PagePress reported (C); exact IDs U | Cypress and Hall enabled in source (S); cover battery behavior U |
| Frontlight / PMIC | MAX77696 paths (S) | controller and PMIC U | same defconfig not proof of actual PMIC; U | MAX77696 source options (S); charge reporting unresolved (C) |
| Wi-Fi | AR6003/ath6kl (S) | chip, driver, calibration U | reported working (C); exact ABI U | BCM4343W (S); dhd reported (C); unresolved |
| USB | PW3 gadget stack (S) | U | U | adb reported (C); full MTP/charger role U |
| Android 8.1 | initial target, no new test | no build evidence | upstream bootstrap report (C), no Ooonana source build | community desktop report (C), no reproducible fork |
| Handoff | existing exact stock profile (S) | new kernel ABI required | separate stock hashes/ATAGs/board required | 2G/2G private-table strategy required |
| Recovery | existing PW3 acceptance plan, not rerun | U | U | U |

Storage values in profiles are nominal marketed capacities, not measured usable space. Unknowns cannot be filled by copying PW3. The source documentation reports 512 MB; treated as nominal 512 MiB in profiles, not measured free RAM.

### Evidence audit

- [Frozen porting research](https://github.com/Ooonana/ooonana-kindle/blob/0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba/docs/design/porting-to-other-models.en.md), sections 1–7: source archive measurements, historical Voyage and Oasis builds. At that point 79 Android patches applied to each; Voyage uImage 3,075,740 bytes and 147 config requests satisfied; corrected Oasis configuration also 147/147, reported uImage 3,245,980 bytes before the final fragment split. No current patch-series build proven. Partial historical tree hashes are not full pins.
- [PW3 source lock](https://github.com/Ooonana/ooonana-kindle/blob/0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba/source-lock.json) pins Amazon member gplrelease/linux-3.0.35.tar.gz SHA-256 fa89453deb9947700cbebde2e840230e69969549be2116a0a72331ac5d2fe6c9. Oasis source identity is a historical claim, not a substitute for independently pinning the Oasis archive. PW4 and Voyage archive URLs/member hashes still missing. Do not download archives without HQ approval.
- [Team 1 upstream research](https://github.com/Ooonana/ooonana-kindle/blob/0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba/docs/ooonana/research/upstream-ports.md) records Voyage PR26 head da6191ea5c0f7fb4778e964226c4deb1df047244. [Public PR26](https://github.com/hbyxabc/readom/pull/26) inspected 2026-11-28; closed, reported bootstrap repack, 53 passed/1 failed/22 not run. Shared RW FAT and storage readiness bypass are not accepted. No code imported.
- [Public Oasis report #35](https://github.com/hbyxabc/readom/issues/35) inspected 2026-11-28; no reproducible fork, contradictory Wi-Fi checkmark versus narrative, inconsistent generation/model description, and reports stock label changes. Treat as leads only. No stock writes, driver-check bypass or copied modules.
- [Duet fragment](https://github.com/Ooonana/ooonana-kindle/blob/0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba/config/models/duet.config): source-level only; old Broadcom trees fail to compile against the provided kernel. Do not force-load stock modules or relax vermagic/symbol/policy checks.

## Common vs device-specific boundaries

| Path | Proposed boundary; no runtime refactor yet |
| --- | --- |
| patches/android-core/; config/android-core.config | generic Android feature intent; re-audit each patch against kernel baseline, driver patches remain per family |
| tools/build-kernel.sh; config/models/ | explicit model/source/config dispatch; no PW3 source fallback; distinct module release |
| boot/profiles/; boot/handoff/; boot/devicedata/ | common verification concepts, target-specific stock ABI, board identity, addresses, reservations, cache/MMU, function hashes, device data formats |
| installer/install/; installer/screens/ | common package/FAT validation, target identity and partition/layout/rendering adapters; never weaken E101 or stock checks |
| device/amazon/pw3/composer/; gralloc/ | reusable CPU composition concepts, independent framebuffer/ioctl/stride/rotation/suspend contract |
| device/amazon/pw3/epdc/; lights/; power/; health/; fuelgauge/; input/; wifi/; rootdir/ | explicit per-model drivers, sysfs/input/USB paths, waveform ownership, battery and SELinux |
| device/amazon/pw3/BoardConfig.mk; pw3.mk; overlays | independent ABI, product, image sizes, density, init and framework configuration |
| apps/eink-center/ | common UI; backend properties and refresh behavior require model-specific contract and authorization |

No actual split of runtime code before second target evidence. Future model implementation PRs each touch one model only per scope rules.

## Work orders and release gates

1. **PW4 first:** Team 1 pin the exact stock archive and board variants; inspect 4.1.15 binder/ashmem/SELinux/seccomp/cgroups, compare actual Android API27 requirements, prune superseded patches, map the EPDC and USB controller APIs. Team 2 propose separate compiler/source locks, output namespace and bounded build plan. Team 3 map recovery and partition layout without writes. No PW3 handoff assumptions.
2. **Voyage:** independently reproduce the entire current patch/config series after approval; pin firmware member and exact stock kernel functions, board IDs and reserved regions. Team 5 validate panel ioctl/rotation/waveform, PagePress and touch. Investigate extent limits without weakening storage verification or enabling shared RW stock FAT.
3. **Oasis 1:** prove 2G/2G transition preserves executable module mapping, reservations and cache state with QEMU fixtures before hardware. Team 2/1 investigate auditable Broadcom source backport or ABI-verified legal on-device use without bundling proprietary binaries, and preserve policy and identity gates. Team 3 validate cover-battery and power-state recovery; Team 5 measure panel/cover/touch independently.
4. **All models:** require exact board and firmware evidence, source URL + member SHA-256 + license inventory, independent kernel/handoff and complete source-built Android receipts, signed model-bound package metadata, cross-model negative tests, and HQ review. Never export stock partitions, identifiers, calibration, keys or proprietary waveforms. Prefer public GPL source with notices; no redistribution of device-owned binary data.
5. **Recovery prerequisites:** spare owner-approved device, verified offline stock/document/Android backups, exact model/firmware restore procedure and rollback path, independently reviewed partition map and read-only probes, no stock root writes, no destructive experiments. Verify power loss, recovery from interrupted install and boot, stock boot and files after return, no blind retries. Team 3 and Team 9 own actual recovery integration.
6. **Physical gates (not run):** after separate HQ approval, test independent signed image, clean offline install, multiple cold boots, touch, full/partial refresh, waveform and temperature, ghosting, frontlight, cover and sleep, battery and USB charge transitions, Wi-Fi reconnect, MTP/authorized adb, app launch, stock return, data preservation and recovery. Record commit, exact firmware/board class, artifact hashes, test results and reviewer; redact identifiers. No model promoted without all gates and HQ sign-off.

Team 1 owns source/security review; Team 2 owns build and common registry; Team 3 owns ROM/handoff integration with Team 2; Team 5 owns display/backend contracts. Team 10 owns only research profiles, validator and this plan. The one proposed shared test registration is for ordinary host CI; no dedicated workflow or manual dispatch. All three experimental models remain outside PW3 release.
