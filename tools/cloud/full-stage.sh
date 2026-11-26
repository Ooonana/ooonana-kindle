#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Prepared dedicated cloud worker only; never provisions or rents a machine.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == self-hosted ]]
[[ $(hostname) == lima-pw3 && $(id -un) == builder && $(id -u) != 0 ]]
[[ $(uname -m) == x86_64 || $(uname -m) == aarch64 ]]
[[ "$CLOUD_VERSION" == "ci-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" ]]
# Additional local attestation, installed by HQ on its dedicated cloud VM.
test -f /etc/ooonana-cloud-worker
grep -qx 'dedicated-cloud-only' /etc/ooonana-cloud-worker
[[ $(stat -c '%u' /etc/ooonana-cloud-worker) == 0 ]]
[[ ! -w /etc/ooonana-cloud-worker ]]
# The checkout must be the very tree the legacy scripts read.
[[ $(realpath /mnt/port) == $(realpath "$GITHUB_WORKSPACE") ]]
[[ $(git -C /mnt/port rev-parse HEAD) == "$GITHUB_SHA" ]]
src=/home/builder/android-src
share=/mnt/build-share
root="$share/cloud-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
mkdir -p "$share/logs"
mkdir "$root"
# This is a conservative initial floor, not a measured AOSP requirement.
free_kib=$(df -Pk "$src" | awk 'NR==2 {print $4}')
(( free_kib >= 40*1024*1024 )) || { echo 'Need at least 40 GiB free beyond the synced AOSP tree'; exit 1; }
dpkg-query -W > "$root/host-packages.txt"
sudo chroot /srv/aosp-x86 dpkg-query -W > "$root/chroot-packages.txt"
python3 /mnt/port/tools/cloud/verify-aosp-inputs.py | tee "$root/manifest-check.txt"
cd /mnt/port
python3 tools/fetch-prebuilts.py
python3 tools/fetch-prebuilts.py --check
export CLOUD_UNPACK_DIR="$root/unpack"
bash tools/cloud/kernel-stage.sh
# No release keys or branding changes: developer package only.
unset PW3_RELEASE_KEY_DIR PW3_BUILD_VERSION
export PW3_BUILD_VARIANT=userdebug PW3_AOSP_INSTALLCLEAN=1
bash tools/run-aosp-build-job.sh
python3 tools/export-aosp-images.py --output "$root/export"
sudo python3 tools/inspect-system-image.py --image "$root/export/system.raw.img" --output "$root/export/filesystem-inspection.json"
python3 installer/build_payload.py --export "$root/export" --data-format 1 --version "$CLOUD_VERSION" --output "$root/payload"
python3 installer/unpack/test_unpack.py "$root/unpack/pw3-unpack" --payload "$root/payload" --scratch "$root/unpack-check"
python3 installer/screens/render_screens.py --manifest "$root/payload/manifest.json" \
  --profile boot/profiles/pw3-5.16.2.1.1.json \
  --cjk-font "$src/external/noto-fonts/cjk/NotoSansCJK-Regular.ttc" \
  --latin-font "$src/external/roboto-fonts/Roboto-Regular.ttf" \
  --latin-title-font "$src/external/roboto-fonts/Roboto-Medium.ttf" --output "$root/screens"
entry_args=(--export "$root/export" --kernel "$share/android-core-kernel"
  --system-path android/system.img --data android/data.img:1879048192
  --name Readom.sh --title Readom --installer "$root/payload" --screens "$root/screens"
  --release-url "https://github.com/Ooonana/ooonana-kindle/releases/download/$CLOUD_VERSION"
  --ca-bundle "$share/toolchains/cacert.pem" --zstd-archive "$share/toolchains/zstd-1.5.6.tar.gz")
python3 boot/build_entry.py "${entry_args[@]}" --output "$root/entry"
python3 boot/build_entry.py "${entry_args[@]}" --output "$root/entry-second"
cmp "$root/entry/launcher/Readom.sh" "$root/entry-second/launcher/Readom.sh"
# Explicit allowlist: never archive the runner home, device data, sources or keys.
mkdir "$root/package"
cp "$root/entry/launcher/Readom.sh" "$root/payload/"*.img.zst "$root/payload/manifest.json" "$root/package/"
cp "$root/export/build-result.json" "$root/package/aosp-build-result.json"
cp "$share/android-core-kernel/build-result.json" "$root/package/kernel-build-result.json"
cp "$share/logs/aosp-system-job.json" "$root/package/"
cp "$root/host-packages.txt" "$root/chroot-packages.txt" "$root/manifest-check.txt" "$root/package/"
printf '%s\n' "$GITHUB_SHA" > "$root/package/source-commit.txt"
printf '%s\n' 'USERDEBUG, PUBLIC TEST KEYS, NOT A RELEASE. Offline only: private GitHub URLs require authentication. No device boot verified.' > "$root/package/NOT-A-RELEASE.txt"
(cd "$root/package"; find . -type f -print0 | sort -z | xargs -0 sha256sum > ../SHA256SUMS; mv ../SHA256SUMS .)
