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
# Upstream release API records exactly the inner Amazon kernel member hash.
# Download this 119,420,718-byte public asset directly; no full Amazon archive.
fetch https://github.com/hbyxabc/readom/releases/download/v0.1.0/linux-3.0.35-amazon-5.16.2.1.1.tar.gz "$(lock kernel member_sha256)" "$archive"
compiler="$share/toolchains/aosp-arm-gcc49-0390252.tar.gz"
expected=$(lock cross_compiler archive_sha256)
revision=$(lock cross_compiler revision)
if [[ ! -f "$compiler" ]]; then
  candidate="$compiler.part"
  url="$(lock cross_compiler repository)/+archive/$revision.tar.gz"
  if curl --proto '=https' --tlsv1.2 --fail --location --retry 1 --max-time 300 --output "$candidate" "$url"; then
    sha256sum "$candidate"
    if verify "$expected" "$candidate"; then mv "$candidate" "$compiler"; fi
  fi
  rm -f "$candidate"
  if [[ ! -f "$compiler" ]]; then
    # The mirror commit AND tree were verified via GitHub metadata. Archive
    # serialization is still a hypothesis; never accept a different SHA.
    tmp=$(mktemp -d "$share/toolchains/compiler-src.XXXXXX")
    trap 'rm -rf "$tmp"; rm -f "$candidate"' EXIT
    git -C "$tmp" init -q
    git -C "$tmp" fetch --depth=1 --no-tags https://github.com/LineageOS/android_prebuilts_gcc_linux-x86_arm_arm-linux-androideabi-4.9.git "$revision"
    [[ $(git -C "$tmp" rev-parse FETCH_HEAD) == "$revision" ]]
    [[ $(git -C "$tmp" rev-parse 'FETCH_HEAD^{tree}') == 16d405c10f4c62b6b7d368640e89d6740ea7fcc2 ]]
    for mode in git gzip gzip9; do
      case "$mode" in
        git) git -C "$tmp" archive --format=tar.gz FETCH_HEAD > "$candidate" ;;
        gzip) git -C "$tmp" archive --format=tar FETCH_HEAD | gzip -n > "$candidate" ;;
        gzip9) git -C "$tmp" archive --format=tar FETCH_HEAD | gzip -n -9 > "$candidate" ;;
      esac
      echo "compiler candidate $mode"
      sha256sum "$candidate"
      if verify "$expected" "$candidate"; then mv "$candidate" "$compiler"; break; fi
    done
    rm -rf "$tmp"
    rm -f "$candidate"
    trap - EXIT
  fi
fi
[[ -f "$compiler" ]] || { echo 'Exact pinned compiler archive unresolved; no compilation attempted' >&2; exit 1; }
verify "$expected" "$compiler"
fetch "$(lock test_libc source_url)" "$(lock test_libc archive_sha256)" "$share/toolchains/musl-1.2.5.tar.gz"
fetch "$(lock installer_zstd source_url)" "$(lock installer_zstd archive_sha256)" "$share/toolchains/zstd-1.5.6.tar.gz"
fetch "$(lock installer_ca_bundle source_url)" "$(lock installer_ca_bundle sha256)" "$share/toolchains/cacert.pem"
bash tools/build-kernel.sh android-core
bash tools/build-test-libc.sh
unpack_dir="${CLOUD_UNPACK_DIR:-$share/cloud-unpack}"
python3 installer/build_unpack.py --zstd-archive "$share/toolchains/zstd-1.5.6.tar.gz" --output "$unpack_dir"
python3 installer/unpack/test_unpack.py "$unpack_dir/pw3-unpack"
