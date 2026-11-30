<!-- SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
     SPDX-License-Identifier: Apache-2.0 -->
# Ooonana E Ink Center (experimental)

Standalone Java app for Android 8.1, API 27. No dependency downloads, Google services, network permissions, root or device nodes. The app saves desired settings locally and can explicitly connect to an approved same-signer service, but that service candidate is disabled and not packaged with the app. The Quick Settings tile opens the app. Window and user-authorized global system brightness requests are supported in source; hardware response is unverified.

Build with Team 2's approved SDK (platform 27, build-tools 34.0.0 locked), JDK 8-compatible javac and zip: `bash apps/eink-center/build-apk.sh`. Output is unsigned, never an installable release. No automatic signing, installation or SDK download. Host tests: `bash apps/eink-center/tests/run-host.sh` (JDK + Python 3; no device). Existing upstream panel suite: `python3 tools/run-tests.py --filter panel`.

The optional USB shell trial tool must only run in an owner-approved physical testing campaign; no root or network ADB. See the engineering contract in docs/ooonana/eink/.

Follow-up: dedicated E Ink host CI runs Java and Python tests. After Team 2 approves SDK inputs and quota, run `bash apps/eink-center/verify-apk.sh` after the build. It verifies ZIP, API 27 manifest and ephemeral signing; not runtime compatibility. Global system brightness now requires user-granted WRITE_SETTINGS and manual mode, uses a local recovery journal, and never changes brightness mode. Per-app assignments are local/manual only. The separate service-candidate source is disabled and excluded from the normal APK; its property transport has not been authorized. Do not enable it before Team 1 and HQ review.

Protocol v2 requires an explicit readiness handshake; the separate service is manifest-disabled and has a second false deployment gate. Boot-epoch recovery refuses stale/unknown records. Automatic per-app and manual refresh have pure host contract models only, not wired runtime features.

Ordinary APK integration freeze: only AndroidManifest.xml, res/ and src/ are APK inputs. The disabled helper must not be included. The ordinary client additionally refuses all helper connections and IPC via CLIENT_DEPLOYMENT_APPROVED=false. The exact two requested permissions are specified in docs/ooonana/eink/integration.json and checked by host fixtures. The canonical compilation/signature proof is Team 2's single HQ-approved SDK lane; do not run a duplicate SDK job or install the smoke APK. Separate future ROM intake also needs an approved independent stable signer, not an ephemeral smoke key.\n
## HQ compilation checkpoint — 2026-11-30

The ordinary E Ink Center APK passed [trial003](https://github.com/Ooonana/ooonana-kindle/actions/runs/46152594895): 55,674-byte unsigned APK, 69 DEX classes, ephemeral signing verification only. The separate backend passed [trial009](https://github.com/Ooonana/ooonana-kindle/actions/runs/46336828125) at immutable Team 5 commit `337511b88007a8a8639318af2843a91f04cfebb2`; the broker passed [trial011](https://github.com/Ooonana/ooonana-kindle/actions/runs/46425267187). These are compile-only/SDK evidence; no retained deployable binary or Android runtime proof. All deployment and property-writer gates remain false. Do not rerun the SDK lane or enable the backend. See [HQ engineering status](../../docs/ooonana/STATUS.md).
