# Ooonana Kindle — final visual approval candidates

**Review only; not authorized for ROM integration.** Actual GitHub Actions run [45918897324](https://github.com/Ooonana/ooonana-kindle/actions/runs/45918897324), source commit 765508cb4e06ee11f487e1942af45a7a900b35cf. Two renders on the same runner were byte-identical. All PNG bytes were recovered from the bounded CI log and independently checked against SHA-256 before committing these documentation previews. No Actions artifact upload, installer package, PGM binary, APK or firmware is retained here.

## Icon — 256 × 256

![Ooonana Kindle icon](icon.png)

## Boot — 1072 × 1448

![Ooonana Kindle boot visual proposal](boot.png)

This is a full-screen artwork proposal, not an installer's coupled BOOT screen or regenerated handoff header. Existing warnings and bilingual recovery information stay intact.

## Sleep — 1072 × 1448

![Ooonana Kindle sleep artwork](sleep.png)

The existing date/battery line is dynamically drawn at the top; the preview intentionally reserves the area. PNG is lossless pixel-equivalent to the generated P5. Chinese sleep artwork remains unchanged.

## Exact conversion receipt

[Machine-readable receipt](receipt.json) includes source, output, preview, font and executable SHA-256, package versions, geometry, and repeat verification.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| boot-preview.pgm | 1552273 | `76bdca7540787e887fc3aa5b466f35e7e16cd02e5b33d852c90f2c4a6375ef70` |
| icon.png | 2561 | `c957a38565cb97be9d88b67a79b8d665da7bd11592ac2e0278e23e5a112b3b5c` |
| sleep-en.pgm | 1552273 | `484db1119f21e2a4448ada6592bd4f0e837d6d9e1b56150e4e8436376efe6607` |
| boot.png (preview) | 17369 | `72571aab93d8a7ba86f68934b9f3c8a1a3add0c8087ab395be52cc1174160867` |
| sleep.png (preview) | 18647 | `8be2848130da3dec86a9d409789dec69b7797b90e23a1ca3acbf3e9707671ba4` |

Reproduce on Ubuntu 24.04 with the package versions in receipt.json, then run:

```sh
python3 docs/ooonana/branding/render_review.py --output /tmp/ooonana-branding-review
```

Compare the generated files and receipt with the committed bytes/hashes; source commit/run ID may differ, all relevant renderer and file hashes must match. Same-worker repeatability is demonstrated; cross-runner reproducibility requires matching toolchain/font and output receipts. Do not treat this review as HQ visual approval.
