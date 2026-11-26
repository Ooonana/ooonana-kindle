#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check pinned AOSP revisions before any full build. No fetching or mutation."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

port = Path("/mnt/port")
src = Path("/home/builder/android-src")
lock = json.loads((port / "source-lock.json").read_text())["aosp"]
manifest = port / lock["resolved_manifest"]
data = manifest.read_bytes()
if hashlib.sha256(data).hexdigest() != lock["resolved_manifest_sha256"]:
    sys.exit("AOSP resolved manifest hash mismatch")

def head(path):
    return subprocess.check_output(
        ["git", "-C", str(path), "rev-parse", "HEAD"], text=True
    ).strip()

if head(src / ".repo/manifests") != lock["manifest_commit"]:
    sys.exit("Manifest checkout revision mismatch")
projects = ET.fromstring(data).findall("project")
if not projects:
    sys.exit("Empty resolved manifest")
for item in projects:
    path = item.get("path", item.get("name"))
    revision = item.get("revision")
    if not path or Path(path).is_absolute() or ".." in Path(path).parts:
        sys.exit("Unsafe project path")
    if not revision or not re.fullmatch("[0-9a-f]{40}", revision):
        sys.exit("Unpinned project: " + path)
    if head(src / path) != revision:
        sys.exit("Wrong project revision: " + path)
print("Verified", len(projects), "AOSP project HEADs and manifest commit")
