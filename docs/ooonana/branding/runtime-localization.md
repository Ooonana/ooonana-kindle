# Runtime localization and removal — follow-up candidate only

Base integrated main 45153430cf2ebaa1a8fad6bfe41755df89e6e450. Alpha 001 raw SHA-256 f84d8ad1a369e2e2478cefd4e84ad75db17cb88ccfc96fe87681c44dc8eab227, verified binary inventory CI 45848691401. Preserve e8573e1 provenance. No image/APK/ART modifications or approval-list entries.

## Runtime localization lanes

| Surface | Existing binary evidence | Next safe change |
| --- | --- | --- |
| PinyinIME | /app/PinyinIME/PinyinIME.apk; no classes.dex, separate odex/vdex, original shared signing certificate | Keep original bytes; separate English keyboard apps/english-keyboard, package org.ooonana.inputmethod.english, explicit user enable/select, no automatic selection. |
| Browser label/icon | /vendor/overlay/PW3BrowserName.apk; platform-signed static overlay | Retain original publisher APK and overlay. A new overlay requires API27 target resource ID/idmap, precedence and signer proof; no existing APK edits. |
| Launcher and Settings/SystemUI | signed/preoptimized core packages | Source text translations only until coherent build and signing/ART closure. Preserve device model, USB and package identifiers. |
| Sleep | /usr/share/pw3/sleep-en.pgm; 1552273 bytes, P5, root:root 0644, SELinux system_file | Visual approval plus exact reproducible P5 SHA; Team3 separate candidate with before hash and exact metadata verified. Preserve Chinese art and dynamic glyphs. |
| Boot/installer | original installer BOOT bilingual text block, fixed renderer geometry and RLE handoff header | Keep original safe bilingual status and recovery text until coordinated boot/installer rebuild; full-screen brand PGM is review only. |
| WeRead | privileged installer and Launcher3Go share signer, separate ART, compiled layout dependency | Staged fresh-layout source transform only; retained-data compatibility and exact permission XML metadata still needed. |

No silent replacement of production signed APKs. Source translations already in main (54 XML/27 Java inspected, 10 controls localized); runtime locale may differ on retained user data, which must not be reset. English-first installer text ordering needs explicit coordinated design and source rebuild, not deleting Chinese or recovery warnings. Record actual compiled strings and font/glyph rendering in later verified image.

## WeRead dependency closure

weread-closure.json is a read-only evidence manifest, not an executable deletion list. It pins actual APK, odex/vdex hashes, signer and compiled launcher dependency from Team3's inventory. The exact permission XML hash has not been inventoried and is null. The original PinyinIME and BrowserName overlay are preserved. The existing launcher layout change mechanism is additive only; removal of the default row alone does not migrate retained data. Need inspect Android 8.1 package removal callbacks and loader treatment of unresolved application shortcuts, safe handling of archived/disabled/promise rows and all profiles. If a targeted migration is needed, run only inside Launcher with exact parsed component, application item type, user/profile scope and only after confirming installer absent; preserve installed Tencent WeRead, all other rows and every user book. No direct database edits or reset. APK removal cannot run until signers, ART, privapp allowlist and rollback are reviewed together.

## Artwork review

render_review.py renders twice on the same runner, makes lossless grayscale PNG previews from PGM pixels, checks decoded equality, and prints exact output/source/tool/font hashes. The short branch-only ordinary CI emits bounded preview PNG bytes in job logs; no artifact storage, build dispatch or system image writes. The preview is not an approved asset manifest. Exact bytes must be regenerated and compared to the receipt before Team3 intake. Boot PNG is only a full-screen visual proposal, not the actual RLE boot header or a replacement recovery screen.

## Source-only English-first installer candidate

prepare_installer_locale.py stages a hash-bound copy of render_screens.py, changing only bilingual layout order in text_block: English title and paragraph first, Chinese immediately after. All wording, warning/error/progress definitions, geometry and other functions are unchanged. The original source remains untouched. Team 2 must render every screen using actual verified fonts, confirm region height/coverage, regenerate both screens.bin and start-picture.h from the same staged renderer, recompile/rebind the handoff and installer and verify their consistency before any runtime promotion. This is separate from the full-screen boot illustration review.

## Retained workspace decision model

weread_workspace_plan.py has no device or SQLite access; it only classifies exact parsed component rows after a hypothetical per-profile PackageManager query. It flags ordinary app rows only when the installer is explicitly absent; disabled/unknown/present, restored/promise rows, other profiles, other components and installed Tencent WeRead are preserved. These are review candidates, not executable deletion instructions. The exact pinned AOSP Launcher3 revision 51722a312d590cd591ae53a87dcf13c113e8407d (config/aosp-8.1.0_r81-resolved.xml) was not accessible from the tested GitHub mirror (404); actual launcher callback/loader behavior remains unverified. No migration is installed. Team 2/3 should inspect the exact applied Launcher source when available and test both fresh and retained data, then decide whether native package removal handling suffices. The model cannot establish behavior of the original signed Launcher APK.

## Verified visual review

Run 45918897324 completed successfully. The exact preview PNGs, receipt and replay commands are in review/; same-worker repeatability proven and every preview hash independently verified from the job log. Candidate sleep bytes 1552273 and SHA-256 484db1119f21e2a4448ada6592bd4f0e837d6d9e1b56150e4e8436376efe6607 match the original size, not the original content. The integration manifest separates proposed_after_sha256 from the still-null approved after_sha256. No Team3 intake approvals, production binaries or Alpha001 identity changed. Normal CI checks the committed review bytes against rerendered pixels and the locked renderer/font/source receipts; changes fail closed pending review.
