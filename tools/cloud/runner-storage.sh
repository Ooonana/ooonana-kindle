#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Never run destructive cleanup outside a disposable standard GitHub VM.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && $(uname -m) == x86_64 ]]
mode=${CLOUD_CLEANUP:-audit}
[[ "$mode" == audit || "$mode" == aggressive ]]
paths=(/usr/local/lib/android /usr/share/dotnet /opt/ghc /usr/local/.ghcup /usr/share/swift /usr/local/share/chromium)
report() {
  echo "=== $1 ==="
  df -Pk "$RUNNER_TEMP"
  for p in "${paths[@]}"; do
    [[ -d "$p" && ! -L "$p" && $(realpath "$p") == "$p" ]] || continue
    sudo du -skx "$p"
  done
}
before=$(df -Pk "$RUNNER_TEMP" | awk 'NR==2 {print $4}')
report before
if [[ "$mode" == aggressive ]]; then
  # Only known unused SDK trees; do not delete runner toolcache, OS packages,
  # Java, Docker, checkout, /mnt, or user data. This profile is not for SDK apps.
  for p in "${paths[@]}"; do
    [[ -d "$p" && ! -L "$p" && $(realpath "$p") == "$p" ]] || continue
    if mountpoint -q "$p"; then echo "Skip mounted $p"; continue; fi
    sudo rm -rf --one-file-system -- "$p"
  done
fi
report after
after=$(df -Pk "$RUNNER_TEMP" | awk 'NR==2 {print $4}')
printf 'mode=%s before_available_kib=%s after_available_kib=%s delta_kib=%s\n' "$mode" "$before" "$after" "$((after-before))" | tee -a "$GITHUB_STEP_SUMMARY"
