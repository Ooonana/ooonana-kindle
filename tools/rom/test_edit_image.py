#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic and real upstream reference checks; no physical install."""
import argparse
import copy
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

import edit_image as rom

def manifest(data, image_sha, asset_commit):
    pairs = [(old, new) for old, new in sorted(rom.ALLOWED["ro.product.locale"])
             if b"ro.product.locale=" + old.encode() + b"\n" in data.splitlines(keepends=True)]
    rom.need(len(pairs) == 1, "expected exactly one upstream Chinese default locale")
    old, new = pairs[0]
    updated = data.replace(b"ro.product.locale=" + old.encode() + b"\n",
                           b"ro.product.locale=" + new.encode() + b"\n")
    return {"schema": 1, "kind": "reference-property-edit", "base_raw_sha256": image_sha,
            "target": rom.TARGET, "before_sha256": rom.digest(data), "after_sha256": rom.digest(updated),
            "asset_commit": asset_commit, "edits": [{"key": "ro.product.locale", "before": old, "after": new}]}

def reject(fn):
    try:
        fn()
    except (ValueError, TypeError, OSError, subprocess.SubprocessError):
        return
    raise ValueError("negative fixture accepted")

def repeat(raw, m, work, size, h):
    first, second = work / "first.raw", work / "second.raw"
    a = rom.edit_image(raw, m, first, h, size)
    b = rom.edit_image(raw, m, second, h, size)
    rom.need(a == b and rom.sha(first) == rom.sha(second) and a["raw_sha256"] != h, "not reproducible")
    reject(lambda: rom.edit_image(raw, m, first, h, size))
    v = rom.verify_existing(raw, m, first, h, size)
    rom.need(v["raw_sha256"] == a["raw_sha256"], "independent verifier digest")
    reject(lambda: rom.verify_existing(raw, m, raw, h, size))
    # Corrupt an unrelated byte in the tail; exact whole-image gate must reject.
    with second.open("r+b") as f:
        f.seek(-1, 2)
        byte = f.read(1)
        f.seek(-1, 2)
        f.write(bytes([byte[0] ^ 1]))
    reject(lambda: rom.exact_diff(first, second, []))
    reject(lambda: rom.verify_existing(raw, m, second, h, size))
    print("ROM EDIT PASS", json.dumps(a, sort_keys=True), flush=True)
    return a

def synthetic(work):
    raw = work / "fixture.raw"
    with raw.open("xb") as f:
        f.truncate(16 << 20)
    root = work / "root"
    root.mkdir()
    data = (b"# fixture\nro.product.locale=zh-CN\nro.product.device=pw3\n" +
            ("ro.build.version.incremental=" + rom.ORIGINAL_INCREMENTAL + "\n").encode() + b"# padding\n" * 1200)
    (root / "build.prop").write_bytes(data)
    (root / "build.prop").chmod(0o600)
    rom.command("mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096", "-d", str(root), str(raw))
    # Runner is unprivileged; explicitly set root ownership and a synthetic SELinux xattr.
    for req in ["set_inode_field /build.prop uid 0", "set_inode_field /build.prop gid 0",
                "set_inode_field /build.prop flags 0x80080",
                "ea_set /build.prop security.selinux u:object_r:system_file:s0",
                "ea_set /build.prop user.fixture preserved"]:
        rom.command("debugfs", "-w", "-R", req, str(raw))
    rom.fsck(raw)
    h = rom.sha(raw)
    m = manifest(data, h, "0" * 40)
    rom.plan(data, m, h)
    mutations = [
        ("base_raw_sha256", "0" * 64), ("target", "/etc/../build.prop"),
        ("before_sha256", "0" * 64), ("after_sha256", "0" * 64),
        ("asset_commit", "main"), ("schema", 2), ("kind", "full-aosp"),
        ("edits", [{"key": "ro.secure", "before": "1", "after": "0"}]),
        ("edits", [{"key": "ro.product.locale", "before": "zh-CN", "after": "xx-XX"}]),
        ("edits", m["edits"] * 2),
    ]
    for k, v in mutations:
        bad = copy.deepcopy(m)
        bad[k] = v
        reject(lambda: rom.plan(data, bad, h))
    dup = data + b"ro.product.locale=zh-CN\n"
    bad = dict(m, before_sha256=rom.digest(dup))
    reject(lambda: rom.plan(dup, bad, h))
    reject(lambda: json.loads('{"schema":1,"schema":2}', object_pairs_hook=rom.unique_object))
    reject(lambda: rom.edit_image(raw, m, work / "bad.raw", "0" * 64, raw.stat().st_size))
    alpha = rom.alpha_manifest(data, m, h)
    wrong = copy.deepcopy(alpha)
    wrong["edits"][1]["after"] = "unexpected"
    reject(lambda: rom.plan(data, wrong, h))
    wrong = dict(alpha, edits=alpha["edits"][1:])
    reject(lambda: rom.plan(data, wrong, h))
    wrong = data.replace(rom.ORIGINAL_INCREMENTAL.encode(), b"unknown.incremental")
    reject(lambda: rom.alpha_manifest(wrong, m, h))
    repeat(raw, alpha, work, raw.stat().st_size, h)
    print("ROM FIXTURES PASS: 20 negative cases; multi-block edit, xattrs, exact image diff, reproducibility", flush=True)

def reference(work, packed, manifest_path):
    rom.need(shutil.disk_usage(work).free >= 3 * (1 << 30), "need 3 GiB scratch")
    raw = work / "reference.raw"
    rom.make_reference_raw(packed, raw)
    data = rom.read_file(raw, work)
    m = rom.read_manifest(manifest_path)
    rom.plan(data, m, rom.RAW_SHA)
    print("REFERENCE BUILD IDENTITY", [line.decode("ascii") for line in data.splitlines() if line.startswith(b"ro.build.version.incremental=")], flush=True)
    print("REFERENCE INODE", rom.debug(raw, "stat /build.prop"), flush=True)
    print("REFERENCE XATTRS", rom.debug(raw, "ea_list /build.prop"), flush=True)
    print("REFERENCE LOCALE EXPERIMENT", json.dumps(m, sort_keys=True), flush=True)
    alpha = rom.alpha_manifest(data, m, rom.RAW_SHA)
    print("ALPHA MANIFEST", json.dumps(alpha, sort_keys=True), flush=True)
    repeat(raw, alpha, work, rom.SYSTEM, rom.RAW_SHA)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reference", type=Path)
    p.add_argument("--manifest", type=Path)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="rom-test-") as d:
        work = Path(d)
        if a.reference:
            rom.need(a.manifest is not None, "reviewed manifest required")
            reference(work, a.reference.resolve(), a.manifest)
        else:
            synthetic(work)

if __name__ == "__main__":
    main()
