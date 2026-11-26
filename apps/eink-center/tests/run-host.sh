#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
javac -d "$tmp" src/org/ooonana/eink/{Policy,DisplayBackend}.java tests/PolicyTest.java
java -cp "$tmp" org.ooonana.eink.PolicyTest > "$tmp/profiles"
python3 -B -m unittest discover -s tests -p 'test_*.py' -v
python3 -B tools/adb_policy.py profiles | diff -u "$tmp/profiles" -
echo "E Ink host tests passed (no device access)"
