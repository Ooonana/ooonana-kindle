#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Verify archive serialization separately from source revision. Never run a compiler here.
set -euo pipefail
cd "$(dirname "$0")/../.."
dest=$1
mkdir -p "$(dirname "$dest")"
lock() { python3 -c 'import json,sys; print(json.load(open("source-lock.json"))["cross_compiler"][sys.argv[1]])' "$1"; }
expected=$(lock archive_sha256)
revision=$(lock revision)
tree=16d405c10f4c62b6b7d368640e89d6740ea7fcc2
mirror=https://github.com/LineageOS/android_prebuilts_gcc_linux-x86_arm_arm-linux-androideabi-4.9.git
printf 'compiler_pin revision=%s tree=%s archive_sha256=%s\n' "$revision" "$tree" "$expected"
verify() { printf '%s  %s\n' "$expected" "$1" | sha256sum -c -; }
if [[ -f "$dest" ]]; then verify "$dest"; exit; fi
tmp=$(mktemp -d "$(dirname "$dest")/compiler-preflight.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
candidate="$tmp/archive.tar.gz"
accept() {
  local origin=$1
  printf 'compiler_candidate origin=%s bytes=%s sha256=%s\n' "$origin" "$(stat -c %s "$candidate")" "$(sha256sum "$candidate" | cut -d' ' -f1)"
  if verify "$candidate"; then
    mv "$candidate" "$dest"
    printf 'COMPILER_ARCHIVE_PIN_PASS origin=%s\n' "$origin"
    return 0
  fi
  if [[ "${COMPILER_TREE_DIAGNOSE:-0}" == 1 ]]; then
    # Provenance-only: never extract or execute, never promote a mismatch.
    timeout 30s python3 tools/cloud/diagnose-compiler-archive.py "$candidate" > "$tmp/tree-diagnosis.log" 2>/dev/null || :
    if ! grep '^COMPILER_ARCHIVE_DIAGNOSIS ' "$tmp/tree-diagnosis.log"; then
      echo 'COMPILER_TREE_DIAGNOSIS_UNAVAILABLE (archive still rejected)'
    fi
  fi
  rm -f "$candidate"
  return 1
}
url="$(lock repository)/+archive/$revision.tar.gz"
if curl --proto '=https' --tlsv1.2 --fail --location --max-time 90 --max-filesize 200000000 --output "$candidate" "$url"; then
  if accept gitiles; then exit 0; fi
fi
rm -f "$candidate"
git init -q "$tmp/git"
timeout 180s git -C "$tmp/git" fetch --depth=1 --no-tags "$mirror" "$revision"
[[ $(git -C "$tmp/git" rev-parse FETCH_HEAD) == "$revision" ]]
[[ $(git -C "$tmp/git" rev-parse 'FETCH_HEAD^{tree}') == "$tree" ]]
git -C "$tmp/git" fsck --no-reflogs --connectivity-only
printf 'COMPILER_TREE_PIN_PASS mirror=%s revision=%s tree=%s\n' "$mirror" "$revision" "$tree"
for mode in git gzip gzip9; do
  case "$mode" in
    git) timeout 60s git -C "$tmp/git" archive --format=tar.gz FETCH_HEAD > "$candidate" ;;
    gzip) timeout 60s git -C "$tmp/git" archive --format=tar FETCH_HEAD | timeout 60s gzip -n > "$candidate" ;;
    gzip9) timeout 60s git -C "$tmp/git" archive --format=tar FETCH_HEAD | timeout 60s gzip -n -9 > "$candidate" ;;
  esac
  if accept "$mode"; then exit 0; fi
done
echo 'Exact compiler archive unresolved; refuse kernel compilation. Tree match alone is not archive acceptance.' >&2
exit 1
