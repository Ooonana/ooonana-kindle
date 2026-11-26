#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Short hosted trial only; no kernel GCC archive or external worker.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && $(uname -m) == x86_64 ]]
test -n "$GITHUB_WORKSPACE"
sudo hostname lima-pw3
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends gcc-arm-linux-gnueabi binutils-arm-linux-gnueabi make qemu-user-static zstd e2fsprogs
if ! id builder >/dev/null 2>&1; then sudo useradd -m -s /bin/bash builder; fi
sudo mkdir -p /mnt/port /mnt/build-share/{toolchains,logs} /home/builder/toolchains
sudo mount --bind "$GITHUB_WORKSPACE" /mnt/port
sudo mount -o remount,bind,ro /mnt/port
sudo chown -R builder:builder /mnt/build-share /home/builder
dpkg-query -W gcc-arm-linux-gnueabi binutils-arm-linux-gnueabi qemu-user-static zstd
sudo -u builder -H bash /mnt/port/tools/cloud/unpacker-stage.sh
# Use independently built unpacker against the published, unmodified image.
# Never run the upstream launcher or mount the image.
sudo -u builder -H python3 /mnt/port/tools/cloud/reference-unpack.py /mnt/build-share/cloud-unpack/pw3-unpack /mnt/build-share/reference
