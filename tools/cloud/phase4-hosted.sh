#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && $(uname -m) == x86_64 ]]
test "$(df -Pk "$RUNNER_TEMP" | awk 'NR==2 {print $4}')" -ge 8388608
sudo hostname lima-pw3
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends gcc-arm-linux-gnueabi binutils-arm-linux-gnueabi make qemu-user-static zstd e2fsprogs python3-pil
if ! id builder >/dev/null 2>&1; then sudo useradd -m -s /bin/bash builder; fi
sudo mkdir -p /mnt/port /mnt/build-share/{toolchains,logs,reference} /home/builder/toolchains
sudo mount --bind "$GITHUB_WORKSPACE" /mnt/port
sudo mount -o remount,bind,ro /mnt/port
sudo chown -R builder:builder /mnt/build-share /home/builder
# Only reference files; never execute the original launcher.
for f in Readom.sh readom-system-v0.1.0.img.zst; do
  sudo -u builder curl --proto '=https' --tlsv1.2 -fL --max-time 120 --max-filesize 200000000 \
    -o "/mnt/build-share/reference/$f" "https://github.com/hbyxabc/readom/releases/download/v0.1.0/$f"
done
sudo -u builder -H bash /mnt/port/tools/cloud/unpacker-stage.sh
read -r ca_url ca_sha < <(python3 -c 'import json; x=json.load(open("source-lock.json"))["installer_ca_bundle"]; print(x["source_url"],x["sha256"])')
sudo -u builder curl --proto '=https' --tlsv1.2 -fL --max-time 60 -o /mnt/build-share/toolchains/cacert.pem "$ca_url"
printf '%s  %s\n' "$ca_sha" /mnt/build-share/toolchains/cacert.pem | sha256sum -c -
dpkg-query -W gcc-arm-linux-gnueabi binutils-arm-linux-gnueabi qemu-user-static zstd python3-pil e2fsprogs
args=()
version="phase4-${GITHUB_SHA:0:12}-control"
if [[ "${PHASE4_STAGE:-control}" == alpha-001 ]]; then
  PHASE4_EDIT_MANIFEST=tools/rom/manifests/alpha-001.json
  [[ "$PHASE4_EDIT_MANIFEST" =~ ^[A-Za-z0-9_-]+(/[A-Za-z0-9_.-]+)+\.json$ ]]
  [[ "$PHASE4_EDIT_MANIFEST" != *..* ]]
  digest=$(sha256sum "/mnt/port/$PHASE4_EDIT_MANIFEST" | cut -d' ' -f1)
  version="phase4-${GITHUB_SHA:0:12}-e${digest:0:8}"
  args=(--edit-manifest "/mnt/port/$PHASE4_EDIT_MANIFEST")
else
  [[ "${PHASE4_STAGE:-control}" == control ]]
fi
sudo -u builder -H env GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_SHA="$GITHUB_SHA" \
  python3 /mnt/port/tools/cloud/reference-repack.py --reference /mnt/build-share/reference \
    --output /mnt/build-share/phase4 --version "$version" \
    --zstd-archive /mnt/build-share/toolchains/zstd-1.5.6.tar.gz --ca-bundle /mnt/build-share/toolchains/cacert.pem "${args[@]}"
