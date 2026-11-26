# Storage fragmentation and data preservation: detailed review

HQ milestone: https://github.com/Ooonana/ooonana-kindle/issues/3

Source baseline: 557de93f404bec6b788cf4a4a58238478c3d0399; reviewed via team/source-audit at 164b10613d8eb85d671af85621c1145e158e1596. Date: 2026-11-26. Static research, no new compilation or physical testing. Paths below refer to baseline unless specified.

## Findings, verified against code

| Boundary | Evidence | Risk and decision |
| --- | --- | --- |
| Limit | device/amazon/pw3/preinit/FileMapFormat.h L22–40: magic, fixed 1024 extents, three mappings. TestFileMapper.h L116–157 stops on 1025th disjoint run; L160–165 sizes dm ioctl buffer using same limit. | Refusal is expected, not data loss by itself. Need file name and actual extent count or explicit lower bound, before handoff. |
| Installer pre-write | installer/install/fatcheck.c L285–310 coalesces runs and refuses measurement above 1024. L330–410 flushes and checks geometry, then maps existing system/data; L421–488 documents two-pass shared-cluster check and new allocation limitation. | A measurement failure is not equivalent to a confirmed cross-link. |
| Failure classification | installer/install/install.c L1289–1340 checks only existing images about to be overwritten. Confirmed shared clusters stop; INST_FAT_UNREADABLE logs and continues (including inability to count over limit). L1853–1860 calls pre-write check, installs, writes state, hand_over; no explicit post-allocation extent validation here. | P0: new image can install yet fail at boot. Separate extent excess, unreadable/unknown, shared, malformed geometry and normal success. Do not claim pre-write proves whole FAT is consistent. Consider failing closed on overwrite with unknown mapping as separate HQ-approved safety change; current behavior is deliberate availability tradeoff. |
| Boot mapping | TestFileInit.h L270–350 mounts FAT read-only/nosuid/nodev/noexec; validates image size and data ext4 UUID; report is optional. L350–420 checks mapping and cross-links before device-mapper creation. Extent summary appears only after successful mapping. | System/data failure stops before mapped write; optional report may be omitted. Error before report mapping may not persist to report.bin. Keep existing protections. |
| Data preservation | install.c L1409–1430 marks data writing, writes template and marks ready. L1440–1460 hand_over requires persisted ready state, protecting data from a later mistaken remake. L1635–1663 infers unaccounted data image as ready and refuses incompatible size/format; IMG_WRITING is treated as incomplete and remade. | Never make fragmentation alone imply IMG_WRITING/IMG_NONE. State corruption and stale writing state need explicit tests; do not assert state alone proves a file empty. |
| Stock root | boot/launcher/helper.c L228–249 checks stock init files and /proc/mounts root ro; L673 guard before installer lock, L813 approx after native dry run (search original_boot_and_root_after_probe), before actual commit. | Keep both checks and original boot hashes. PR13 closed unmerged. Improve diagnostics and read-only troubleshooting; do not import relaxed guard. Review duplicate mounts, errors and stale errno; not verified as robust against hostile stock root. |

Community: upstream [#36](https://github.com/hbyxabc/readom/issues/36) reports PW3 data 1587→684 extents with byte-identical verified empty template; [#27](https://github.com/hbyxabc/readom/issues/27) reports Voyage system 1560 runs. [PR26](https://github.com/hbyxabc/readom/pull/26) closed unmerged; 8192 capacity requires all receipt consumers rebuilt and independent protection retained. Do not replay repair scripts on devices. Treat reports as leads.

## ABI and resource analysis

Each extent is 3 uint64 fields (24 bytes); array only is 24 KiB per mapping at 1024, 192 KiB at 8192. Three arrays total 72 KiB vs 576 KiB before metadata/alignment. This is calculated from source, not measured compiled stack usage. Stack objects include installer/install/fatcheck.c L338 maps, TestFileInit.h L350 maps, SystemStamp.h L68 expected stamp; check all consumers and buffers, including InitCheck.cpp L226–240. Pairwise overlap checks in TestFileMapper.h L42–89 have quadratic worst-case scaling (8x entries can mean ~64x pair comparisons), plus dm ioctl buffer capacity. Do not simply replace define. Consider diagnostics-only patch first, then bounded ABI-versioned capacity increase with measured memory, stack, runtime and compatibility. Reject old/new receipt mismatch explicitly. Keep read-only FAT and separate writable /data map.

## Regression matrix (proposed, not executed)

| Test | Expected |
| --- | --- |
| 1023, 1024, 1025 runs per system/data; contiguous and fragmented | Within cap passes; above cap refuses named image with count/lower bound and cap. |
| Optional report missing, malformed, over-limit | Omit report; boot still possible if mandatory maps sound; no write to unknown report. |
| Existing data image with non-template bytes and excessive extents | No overwrite, delete, truncate, state downgrade or silent rebuild. |
| New image gets excessive extents after allocation | Installer refuses handoff with actionable diagnosis; data and system preserved for next inspection. |
| FAT cross-link into unrelated book, overlapping map, hole, out-of-volume sector, read error | Distinguish sharing and unknown; never create unsafe dm target; assert unrelated book hash unchanged. |
| Extents changed between read and map, concurrent USB/second tap | Abort or serialize; no race bypass, keep original lock and mount rules. |
| ENOSPC / interruption before, during and after writing data/state; fsync failure | No handoff without durable state; previous personal data untouched; retry only verified incomplete creation. |
| Existing data with absent state, incorrect format, stale writing state | Preserve unknown user data; refuse ambiguous state pending recovery decision. |
| Root rw/ro, malformed mount table, boot-file mismatch, root changes after probe | Fail closed before commit; precise reason, no stock writes; virtual fixture distinct from hardware. |
| 8192 experiment: 8191/8192/8193, old receipt, changed stamp | ABI mismatch rejected, no stack overflow; measure allocation and runtime, run PW3 baseline regression. |

Existing host evidence run 45838043450: file-mapper 160 checks, fat-cross-link 130, installer 171/171, installer-fatcheck 17/17, system-recheck 26 checks; 52 suites passed overall, 21 skipped. tools/preinit-pack/tests/test_file_mapper.c L179 already asserts 1025 rejection; expand, don't duplicate. installer/install/test_install.py L678–688 asserts current unreadable pre-check continues: explicitly change expectation only in separate reviewed safety patch. Existing tests exercise small synthetic images; physical power-loss and real FAT layout remain unverified.

Execution order after quota approval: host syscall fixture and small synthetic FAT volume; QEMU diskless negative tests; full candidate receipt checks; only then physical validation on authorized expendable test setup. No modification of OS or actual device in this research. HQ milestone remains open until owners accept the decisions.
