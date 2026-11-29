#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile and run the actual dependency-free Java model, with no downloads."""
import pathlib
import subprocess
import tempfile
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[1]
ANDROID = "{http://schemas.android.com/apk/res/android}"

def main():
    manifest = ET.parse(ROOT / "AndroidManifest.xml").getroot()
    assert manifest.get("package") == "org.ooonana.readerhub"
    assert not any(node.tag.startswith("uses-permission") for node in manifest)
    assert ANDROID + "sharedUserId" not in manifest.attrib
    sdk = manifest.find("uses-sdk")
    assert sdk.get(ANDROID + "minSdkVersion") == sdk.get(ANDROID + "targetSdkVersion") == "27"
    app = manifest.find("application")
    assert app.get(ANDROID + "allowBackup") == "false"
    assert len(app.findall("activity")) == 1
    activity = app.find("activity")
    assert activity.get(ANDROID + "name") == ".MainActivity"
    assert activity.get(ANDROID + "exported") == "true"
    assert activity.get(ANDROID + "launchMode") == "singleTask"
    assert {x.get(ANDROID + "name") for x in activity.findall("intent-filter/action")} == {"android.intent.action.MAIN", "org.ooonana.readerhub.action.SHOW_RECENTS"}
    assert not activity.findall("intent-filter/data")
    assert app.get(ANDROID + "debuggable") == "false"
    assert ET.parse(ROOT / "res/drawable/ic_reader_hub.xml").getroot().tag == "vector"
    assert not any(app.findall(tag) for tag in ("provider", "receiver", "service"))
    with tempfile.TemporaryDirectory() as temp:
        subprocess.run(["javac", "--release", "8", "-d", temp, str(ROOT / "src/org/ooonana/readerhub/Library.java"), str(ROOT / "src/org/ooonana/readerhub/IndexStore.java"), str(ROOT / "src/org/ooonana/readerhub/ApkEvidence.java"), str(ROOT / "tests/LibraryTest.java")], check=True, timeout=30)
        subprocess.run(["java", "-cp", temp, "org.ooonana.readerhub.LibraryTest"], check=True, timeout=10)
    subprocess.run([sys.executable, str(ROOT.parents[1] / "docs/ooonana/apps/inspect_apk.py"), "--self-test"], check=True, timeout=10)
    print("Reader Hub manifest contract passed; Android adapter not compiled or executed")

if __name__ == "__main__":
    main()
