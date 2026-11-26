#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
out=$1
mkdir "$out"
cp -a /mnt/build-share/android-core-kernel "$out/"
mkdir "$out/unpack"
cp /mnt/build-share/cloud-unpack/{pw3-unpack,build-result.json} "$out/unpack/"
cp /mnt/build-share/logs/cloud-host-packages.txt "$out/"
cp "$RUNNER_TEMP/team2-kernel-disk.tsv" "$RUNNER_TEMP/team2-kernel-time.txt" "$out/"
printf '%s\n' "$GITHUB_SHA" > "$out/source-commit.txt"
(cd "$out"; find . -type f -print0 | sort -z | xargs -0 sha256sum > "$RUNNER_TEMP/team2-sums"; mv "$RUNNER_TEMP/team2-sums" SHA256SUMS)
python3 tools/cloud/verify-kernel-artifact.py "$out" "$GITHUB_SHA"
# Conservative per-bundle ceiling, not a claim of remaining storage allowance.
bytes=$(du -sb "$out" | cut -f1)
(( bytes <= 100*1024*1024 )) || { echo "Bundle exceeds 100 MiB cap"; exit 1; }
cat "$out/SHA256SUMS"
