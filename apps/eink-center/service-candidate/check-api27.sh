#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
# Compile-only check. No download, signing, APK creation or install.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ANDROID_SDK_ROOT:?HQ-approved SDK required}"
: "${JAVA_HOME:?HQ-approved JDK17 required}"
: "${APPROVED_ANDROID_JAR_SHA256:?Team2 approved API27 android.jar SHA256 required}"
jar="$ANDROID_SDK_ROOT/platforms/android-27/android.jar"
[[ "$APPROVED_ANDROID_JAR_SHA256" =~ ^[0-9a-f]{64}$ ]]
[[ "$(sha256sum "$jar" | cut -d' ' -f1)" == "$APPROVED_ANDROID_JAR_SHA256" ]]
"$JAVA_HOME/bin/javac" -version 2>&1 | grep -Eq '^javac 17(\.|$)'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/client" "$tmp/backend"
mapfile -t client < <(find src -type f -name '*.java' | LC_ALL=C sort)
mapfile -t wire < <(find platform-contract/src -type f -name '*.java' | LC_ALL=C sort)
[[ ${#wire[@]} -eq 2 ]]
mapfile -t backend < <(find service-candidate/src -type f -name '*.java' | LC_ALL=C sort)
[[ ${#client[@]} -gt 0 && ${#backend[@]} -gt 0 ]]
shared=()
for n in Policy PropertyTransaction RecoveryEpoch CandidateIdentity OwnerSession RollbackBudget AsyncOperation RuntimeEvidence RecoveryRecord SessionFence PlatformEvidence BootEvidence FocusFence ReadingWatch StateCodec EpdcProtocol ForegroundPlanner ForegroundCoordinator CompositorRefreshBridge RefreshCompletion; do
    shared+=("src/org/ooonana/eink/$n.java")
done
"$JAVA_HOME/bin/javac" -encoding UTF-8 -source 8 -target 8 -bootclasspath "$jar" -d "$tmp/client" "${client[@]}"
"$JAVA_HOME/bin/javac" -encoding UTF-8 -source 8 -target 8 -bootclasspath "$jar" -d "$tmp/backend" "${shared[@]}" "${wire[@]}" "${backend[@]}"
echo "API27_COMPILE_ONLY_PASS client_sources=${#client[@]} backend_sources=${#backend[@]} shared_sources=${#shared[@]} wire_sources=${#wire[@]}"
