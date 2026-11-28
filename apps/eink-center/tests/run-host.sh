#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
javac --release 8 -d "$tmp" src/org/ooonana/eink/{Policy,DisplayBackend,PropertyTransaction,StateCodec,BrightnessTransaction,EpdcProtocol,RecoveryEpoch,ForegroundPlanner,RefreshCompletion,CandidateIdentity,RollbackBudget,OwnerSession,ForegroundCoordinator,CompositorRefreshBridge,AsyncOperation,RuntimeEvidence,RecoveryRecord,SessionFence,PlatformEvidence,BootEvidence,FocusFence,ReadingWatch}.java tests/PolicyTest.java tests/ExtendedTest.java tests/AdvancedTest.java tests/BackendContinuationTest.java tests/AsyncBackendTest.java tests/ProcessRecoveryTest.java tests/PlatformLifecycleTest.java tests/BootLifetimeTest.java tests/ReadingContinuityTest.java
java -cp "$tmp" org.ooonana.eink.PolicyTest > "$tmp/profiles"
java -cp "$tmp" org.ooonana.eink.ExtendedTest
java -cp "$tmp" org.ooonana.eink.AdvancedTest
java -cp "$tmp" org.ooonana.eink.BackendContinuationTest
java -cp "$tmp" org.ooonana.eink.AsyncBackendTest
java -cp "$tmp" org.ooonana.eink.ProcessRecoveryTest
java -cp "$tmp" org.ooonana.eink.PlatformLifecycleTest
java -cp "$tmp" org.ooonana.eink.BootLifetimeTest
java -cp "$tmp" org.ooonana.eink.ReadingContinuityTest
bash platform-contract/run-host.sh
bash -n service-candidate/check-api27.sh
python3 -B -m unittest discover -s tests -p 'test_*.py' -v
python3 -B tools/adb_policy.py profiles | diff -u "$tmp/profiles" -
echo "E Ink host tests passed (no device access)"
