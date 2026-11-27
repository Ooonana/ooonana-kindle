#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
[[ $(hostname) == lima-pw3 && $(id -un) == builder ]]
cd /mnt/port
share=/mnt/build-share
archive=/mnt/kernel-inputs/amazon-5.16.2.1.1/linux-3.0.35.tar.gz
mkdir -p "$share/toolchains" "$share/logs"
lock() { python3 -c 'import json,sys; print(json.load(open("source-lock.json"))[sys.argv[1]][sys.argv[2]])' "$@"; }
verify() { printf '%s  %s\n' "$1" "$2" | sha256sum -c -; }
fetch() {
  local url=$1 hash=$2 dest=$3
  if [[ ! -f "$dest" ]]; then
    curl --proto '=https' --tlsv1.2 --fail --location --max-time 1200 --output "$dest.part" "$url"
    verify "$hash" "$dest.part"
    mv "$dest.part" "$dest"
  fi
  verify "$hash" "$dest"
}
compiler="$share/toolchains/aosp-arm-gcc49-0390252.tar.gz"
# The standalone preflight runs before kernel acquisition on manual hosted trials;
# this invocation also checks existing bytes and preserves the upstream pin.
timeout 8m bash tools/cloud/compiler-preflight.sh "$compiler"
# Upstream release API records exactly the inner Amazon kernel member hash.
# Download this 119,420,718-byte public asset directly; no full Amazon archive.
fetch https://github.com/hbyxabc/readom/releases/download/v0.1.0/linux-3.0.35-amazon-5.16.2.1.1.tar.gz "$(lock kernel member_sha256)" "$archive"
bash tools/build-kernel.sh android-core
python3 tools/cloud/capture-kernel-footprint.py
bash tools/cloud/unpacker-stage.sh
