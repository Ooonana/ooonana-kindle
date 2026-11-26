#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Independent of the old kernel GCC archive. No device interaction.
set -euo pipefail
[[ $(hostname) == lima-pw3 && $(id -un) == builder ]]
cd /mnt/port
share=/mnt/build-share
mkdir -p "$share/toolchains" "$share/logs"
fetch_locked() {
  local key=$1 dest=$2
  read -r url digest < <(python3 -c 'import json,sys; a=json.load(open("source-lock.json"))[sys.argv[1]]; print(a["source_url"],a["archive_sha256"])' "$key")
  if [[ ! -f "$dest" ]]; then
    curl --proto '=https' --tlsv1.2 --fail --location --retry 1 --max-time 60 --output "$dest.part" "$url"
    printf '%s  %s\n' "$digest" "$dest.part" | sha256sum -c -
    mv "$dest.part" "$dest"
  fi
  printf '%s  %s\n' "$digest" "$dest" | sha256sum -c -
}
fetch_locked test_libc "$share/toolchains/musl-1.2.5.tar.gz"
fetch_locked installer_zstd "$share/toolchains/zstd-1.5.6.tar.gz"
export PW3_KERNEL_JOBS=2
bash tools/build-test-libc.sh > "$share/logs/musl-build.log" 2>&1 || { tail -n 60 "$share/logs/musl-build.log"; exit 1; }
out="${CLOUD_UNPACK_DIR:-$share/cloud-unpack}"
python3 installer/build_unpack.py --zstd-archive "$share/toolchains/zstd-1.5.6.tar.gz" --output "$out" --readelf /usr/bin/arm-linux-gnueabi-readelf
python3 installer/unpack/test_unpack.py "$out/pw3-unpack"
arm-linux-gnueabi-gcc --version
arm-linux-gnueabi-readelf -h -lW "$out/pw3-unpack"
sha256sum "$out/pw3-unpack" "$out/build-result.json"
echo 'ARM_UNPACKER_SOURCE_BUILD_PASS'
