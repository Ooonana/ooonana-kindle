#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Sample available space (not an exact instantaneous peak), log wall/CPU/RSS.
set -euo pipefail
stage=$1; shift
[[ "$stage" =~ ^[a-z-]+$ ]]
log="$RUNNER_TEMP/team2-$stage-disk.tsv"
sample() {
  printf '%s\t%s\n' "$(date -u +%s)" "$(df -Pk "$RUNNER_TEMP" | awk 'NR==2 {print $4}')"
}
sample > "$log"
(while sleep 10; do sample >> "$log"; done) &
sampler=$!
finish() {
  rc=$?
  trap - EXIT
  kill "$sampler" 2>/dev/null || true
  wait "$sampler" 2>/dev/null || true
  sample >> "$log"
  cat "$log"
  awk 'NR==1{first=$2;min=$2} $2<min{min=$2} END{printf "start_available_kib=%d min_sampled_available_kib=%d max_sampled_delta_kib=%d\n",first,min,first-min}' "$log" | tee -a "$GITHUB_STEP_SUMMARY"
  test ! -f "$RUNNER_TEMP/team2-$stage-time.txt" || cat "$RUNNER_TEMP/team2-$stage-time.txt" | tee -a "$GITHUB_STEP_SUMMARY"
  exit "$rc"
}
trap finish EXIT
/usr/bin/time -v -o "$RUNNER_TEMP/team2-$stage-time.txt" "$@"
