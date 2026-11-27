#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_SDK_ROOT:?Approved SDK required}"
bt="$ANDROID_SDK_ROOT/build-tools/34.0.0"
apk="${1:-build/eink-center-unsigned.apk}"
apk=$(realpath "$apk")
test -f "$apk"
for tool in aapt2 apksigner zipalign; do test -x "$bt/$tool"; done
"$bt/zipalign" -c 4 "$apk"
"$bt/aapt2" dump badging "$apk" | tee /dev/stderr | python3 -c '
import sys
s=sys.stdin.read()
for token in ("package: name=\x27org.ooonana.eink\x27","sdkVersion:\x2727\x27","targetSdkVersion:\x2727\x27","launchable-activity: name=\x27org.ooonana.eink.MainActivity\x27"):
    if token not in s: raise SystemExit("missing "+token)
import re
permissions=re.findall(r"^uses-permission: name=\x27([^\x27]+)\x27",s,re.M)
all_permission_lines=re.findall(r"^uses-permission[^\n]*",s,re.M)
expected={"android.permission.WRITE_SETTINGS","org.ooonana.eink.backend.CONTROL_EPDC"}
if set(permissions)!=expected or len(permissions)!=len(expected) or len(all_permission_lines)!=len(expected): raise SystemExit("permission mismatch: "+repr(all_permission_lines))
'
python3 - "$apk" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    names=z.namelist()
    assert len(names)==len(set(names)), "duplicate ZIP entries"
    assert z.testzip() is None, "bad ZIP CRC"
    assert {"AndroidManifest.xml","resources.arsc","classes.dex"} <= set(names)
    assert z.read("classes.dex",)[:4]==b"dex\n"
    assert not any(n.startswith("lib/") or n.startswith("META-INF/") or n=="classes2.dex" for n in names)
PY
sha256sum "$apk"
# Ephemeral test key and signed copy only; never publish or install either.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
keytool -genkeypair -noprompt -keystore "$tmp/test.p12" -storetype PKCS12 -storepass ephemeral-test-only -keypass ephemeral-test-only -alias proof -keyalg RSA -keysize 2048 -validity 1 -dname "CN=Ooonana ephemeral APK proof"
"$bt/apksigner" sign --ks "$tmp/test.p12" --ks-pass pass:ephemeral-test-only --key-pass pass:ephemeral-test-only --min-sdk-version 27 --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled false --v4-signing-enabled false --out "$tmp/proof.apk" "$apk"
"$bt/apksigner" verify --min-sdk-version 27 --max-sdk-version 27 --verbose --print-certs "$tmp/proof.apk" | tee "$tmp/verify.txt"
grep -Fq "Verified using v2 scheme (APK Signature Scheme v2): true" "$tmp/verify.txt"
"$bt/zipalign" -c 4 "$tmp/proof.apk"
sha256sum "$tmp/proof.apk"
echo "API 27 structural/signature proof only; ephemeral signed copy destroyed; no install or production signature."
