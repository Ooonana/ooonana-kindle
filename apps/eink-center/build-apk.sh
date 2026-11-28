#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
# Developer-only helper; canonical HQ proof uses Team 2 SDK-locked workflow.
cd "$(dirname "$0")"
: "${ANDROID_SDK_ROOT:?Set to Team 2 approved SDK path}"
sdk="$ANDROID_SDK_ROOT/platforms/android-27/android.jar"
bt="$ANDROID_SDK_ROOT/build-tools/34.0.0"
test -f "$sdk"
for tool in aapt2 d8 zipalign; do test -x "$bt/$tool"; done
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
mkdir -p "$out/classes" "$out/dex"
"$bt/aapt2" compile --dir res -o "$out/resources.zip"
"$bt/aapt2" link -I "$sdk" --manifest AndroidManifest.xml -o "$out/resources.apk" "$out/resources.zip"
javac -encoding UTF-8 -source 8 -target 8 -bootclasspath "$sdk" -d "$out/classes" src/org/ooonana/eink/*.java
jar cf "$out/classes.jar" -C "$out/classes" .
"$bt/d8" --min-api 27 --lib "$sdk" --output "$out/dex" "$out/classes.jar"
(cd "$out/dex" && zip -q "$out/resources.apk" classes.dex)
"$bt/zipalign" -f 4 "$out/resources.apk" "$out/eink-center-unsigned.apk"
"$bt/zipalign" -c 4 "$out/eink-center-unsigned.apk"
mkdir -p build
cp "$out/eink-center-unsigned.apk" build/
sha256sum build/eink-center-unsigned.apk
echo "Unsigned APK only; signing and installation not authorized by this script."
