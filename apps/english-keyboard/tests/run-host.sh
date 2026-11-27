#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
app="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pkg=org/ooonana/inputmethod/english
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
javac -encoding UTF-8 -source 8 -target 8 -d "$tmp" "$app/src/$pkg/KeyLayout.java" "$app/tests/$pkg/KeyLayoutTest.java"
java -cp "$tmp" org.ooonana.inputmethod.english.KeyLayoutTest
