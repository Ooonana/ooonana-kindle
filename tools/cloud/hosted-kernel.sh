#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Only a disposable GitHub-hosted runner; never run on a workstation.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && $(uname -m) == x86_64 ]]
test -n "$GITHUB_WORKSPACE"
sudo hostname lima-pw3
sudo apt-get update
sudo apt-get install -y --no-install-recommends build-essential gcc-arm-linux-gnueabi binutils-arm-linux-gnueabi git ca-certificates curl bison flex libssl-dev libncurses-dev u-boot-tools bc python3 xz-utils cpio rsync file qemu-user-static zstd
if ! id builder >/dev/null 2>&1; then sudo useradd -m -s /bin/bash builder; fi
sudo mkdir -p /mnt/port /mnt/kernel-inputs/amazon-5.16.2.1.1 /mnt/build-share/{toolchains,logs} /home/builder/toolchains
sudo mount --bind "$GITHUB_WORKSPACE" /mnt/port
sudo mount -o remount,bind,ro /mnt/port
sudo chown -R builder:builder /mnt/kernel-inputs /mnt/build-share /home/builder
# No aggressive deletion of runner software, no extra volumes, no paid resources.
free_kib=$(df -Pk /mnt/build-share | awk 'NR==2 {print $4}')
(( free_kib >= 8*1024*1024 )) || { echo 'Insufficient kernel scratch space (8 GiB minimum estimate)'; exit 1; }
dpkg-query -W | sudo tee /mnt/build-share/logs/cloud-host-packages.txt >/dev/null
df -h /mnt/build-share
