# Phase 4 technical research (Team 1)

HQ [issue #6](https://github.com/Ooonana/ooonana-kindle/issues/6), pinned base 7a0c7a33f70d6a3e961f60b259d7650e9b29c164. GitHub only, strict $0, private. No hardware or feature edits.

- [Localization and branding](localization-branding.md)
- [APK signing, ART and SELinux](apk-art-selinux.md)
- [Reference-derived repack integrity](reference-repack.md)
- [Source evidence](source-evidence.md)
- [Baseline anchor checker](audit-source.cjs)

Executed the same JS anchor logic on 12 pinned source files via connector: 28/28 matched, 5/5 negative fixtures rejected. CLI wrapper not run by Actions. Anchors are not semantic or binary integrity proof. No new job or upload requested; opening PR may trigger ordinary host CI. Actual image APK/signature/xattr inventory, RRO/IME runtime, structured reference extraction and new helper build remain unverified. Team 2/3 own binary experiments, Team 4 owns resource edits. No functional changes or root README edits. Hardware deferred, no stable/bootable claims.
