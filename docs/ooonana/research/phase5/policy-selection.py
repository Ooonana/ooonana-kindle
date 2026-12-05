#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Classify policy selection from Team 3's COMPLETE hash-checked image snapshot.

Invoke only within an already approved reference image job. No download, write,
target execution, policy load, or extra manual dispatch. The function classify()
can reuse the in-memory snapshot from system_apk.inventory's caller.
"""
import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

ROOT = Path(__file__).resolve().parents[4]
PINNED_IMAGES = {
    "968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a",
    "f84d8ad1a369e2e2478cefd4e84ad75db17cb88ccfc96fe87681c44dc8eab227",
}
MARKER = "/etc/selinux/plat_sepolicy.cil"
PATHS = (
    MARKER,
    "/etc/selinux/plat_and_mapping_sepolicy.cil.sha256",
    "/vendor/etc/selinux/precompiled_sepolicy",
    "/vendor/etc/selinux/precompiled_sepolicy.plat_and_mapping.sha256",
    "/vendor/etc/selinux/nonplat_sepolicy.cil",
    "/vendor/etc/selinux/plat_sepolicy_vers.txt",
)
PREFIXES = ("/etc/selinux/", "/vendor/etc/selinux/", "/odm/etc/selinux/")

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def classify(entries, raw_sha):
    require(raw_sha in PINNED_IMAGES, "exact approved reference or Alpha 001 only")
    require(isinstance(entries, dict) and "/" in entries and
            stat.S_ISDIR(entries["/"]["mode"]), "complete root snapshot required")
    def probe(path):
        # A symlink or special ancestor could change init's lookup; never treat
        # the absence of a walked descendant as proof in that case.
        for ancestor in reversed(PurePosixPath(path).parents):
            key = str(ancestor)
            if key not in entries:
                require(path not in entries, "incomplete snapshot: " + path)
                return {"present": False}
            require(stat.S_ISDIR(entries[key]["mode"]), "non-directory ancestor: " + key)
        if path not in entries:
            return {"present": False}
        e = entries[path]
        require(stat.S_ISREG(e["mode"]) and
                re.fullmatch("[0-9a-f]{64}", e.get("sha256", "")),
                "policy marker is nonregular or unreadable: " + path)
        return {"present": True, "bytes": e["bytes"], "sha256": e["sha256"],
                "mode": oct(e["mode"]), "uid": e["uid"], "gid": e["gid"],
                "xattrs": e["xattrs"]}
    paths = {p: probe(p) for p in PATHS}
    # A directory or dangling symlink is a blocker, not an absent marker.
    mapping = [p for p in sorted(entries) if p.startswith("/etc/selinux/mapping/")]
    maps = {p: probe(p) for p in mapping}
    return {
        "kind": "reference-system-policy-selection",
        "raw_sha256": raw_sha, "snapshot_entry_count": len(entries),
        "init_marker_device_path": "/system" + MARKER,
        "selection_expected_from_image": ("split-policy-present-needs-hash-and-load-review"
                                          if paths[MARKER]["present"]
                                          else "monolithic-policy-expected"),
        "paths": paths, "mapping_files": maps,
        "policy_directory_paths": [p for p in sorted(entries)
                                   if p.startswith(PREFIXES)],
        "loaded_policy_verified": False, "device_tested": False,
    }

def self_test():
    h = sorted(PINNED_IMAGES)[0]
    directory = {"mode": stat.S_IFDIR | 0o755}
    f = {"mode": stat.S_IFREG | 0o644, "bytes": 1, "sha256": "a"*64,
         "uid": 0, "gid": 0, "xattrs": {}}
    entries = {"/": directory, "/etc": directory, "/etc/selinux": directory}
    require(classify(entries, h)["selection_expected_from_image"] ==
            "monolithic-policy-expected", "absent fixture")
    require(classify({**entries, MARKER: f}, h)["paths"][MARKER]["present"],
            "present fixture")
    for bad, digest in [
        ({**entries, "/etc/selinux": {"mode": stat.S_IFLNK | 0o777}}, h),
        ({**entries, MARKER: {"mode": stat.S_IFLNK | 0o777}}, h),
        ({**entries, MARKER: directory}, h),
        ({**entries}, "0"*64),
        ({"/etc": directory}, h),
    ]:
        try:
            classify(bad, digest)
        except ValueError:
            continue
        raise AssertionError("negative selection fixture accepted")
    print("POLICY_SELECTION_FIXTURES_PASS 2 positive / 5 negative")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("image", type=Path, nargs="?")
    p.add_argument("--sha256", choices=sorted(PINNED_IMAGES))
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    if a.self_test:
        self_test()
    if a.image is None:
        require(a.self_test, "image required")
        return
    require(a.sha256 and os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and os.geteuid()!=0,
            "approved isolated hosted job only")
    sys.path.insert(0, str(ROOT/"tools/rom"))
    import system_apk
    # Existing Team 3 code uses the verified read-only ext4 snapshot, including
    # before/after SHA checks and noexec,nodev,nosuid,noload mount.
    result = classify(system_apk.snapshot(a.image, a.sha256), a.sha256)
    print("EPDC_SYSTEM_POLICY_SELECTION " + json.dumps(result, sort_keys=True))

if __name__ == "__main__":
    main()
