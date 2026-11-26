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
    curl --proto '=https' --tlsv1.2 --fail --location --retry 2 --max-time 1200 --output "$dest.part" "$url"
    verify "$hash" "$dest.part"
    mv "$dest.part" "$dest"
  fi
  verify "$hash" "$dest"
}
if [[ ! -f "$archive" ]]; then
  # Stream the outer Amazon tarball, saving only the pinned inner member.
  curl --proto '=https' --tlsv1.2 --fail --location --max-time 1200 "$(lock kernel source_url)" |
    tar -xzOf - "$(lock kernel member)" > "$archive.part"
  verify "$(lock kernel member_sha256)" "$archive.part"
  mv "$archive.part" "$archive"
fi
verify "$(lock kernel member_sha256)" "$archive"
compiler="$share/toolchains/aosp-arm-gcc49-0390252.tar.gz"
# Gitiles is a candidate source, not evidence that its generated tar matches the
# upstream archive. If absent or different, fail; a prepared worker may supply
# the exact upstream archive out of band. Do not change the checksum.
fetch "$(lock cross_compiler repository)/+archive/$(lock cross_compiler revision).tar.gz" "$(lock cross_compiler archive_sha256)" "$compiler"
fetch "$(lock test_libc source_url)" "$(lock test_libc archive_sha256)" "$share/toolchains/musl-1.2.5.tar.gz"
fetch "$(lock installer_zstd source_url)" "$(lock installer_zstd archive_sha256)" "$share/toolchains/zstd-1.5.6.tar.gz"
fetch "$(lock installer_ca_bundle source_url)" "$(lock installer_ca_bundle sha256)" "$share/toolchains/cacert.pem"
bash tools/build-kernel.sh android-core
bash tools/build-test-libc.sh
unpack_dir="${CLOUD_UNPACK_DIR:-$share/cloud-unpack}"
python3 installer/build_unpack.py --zstd-archive "$share/toolchains/zstd-1.5.6.tar.gz" --output "$unpack_dir"
python3 installer/unpack/test_unpack.py "$unpack_dir/pw3-unpack"
