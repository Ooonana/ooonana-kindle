#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Inspect verified upstream bytes; add a harmless marker to a disposable copy.
Never produce an installer or an installable package. Linux host tools only.
"""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

from verify import REFERENCE, checked, ext4_header, need, sha

def run(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True).stdout

def dump(image, path, dest):
    need(not dest.exists(), "dump destination already exists")
    run("debugfs", "-R", f"dump {path} {dest}", str(image))
    need(dest.is_file(), f"debugfs did not extract {path}")

def fsck(image):
    proc = subprocess.run(["e2fsck", "-f", "-n", str(image)], capture_output=True, text=True)
    need(proc.returncode == 0, "read-only e2fsck: " + proc.stdout + proc.stderr)

def main():
    work = Path(sys.argv[1]).resolve()
    need(work.is_dir() and not any(c.isspace() for c in str(work)), "lab directory")
    for name, (size, digest) in REFERENCE.items():
        checked(work / name, size, digest)
    need(shutil.disk_usage(work).free >= 3 * (1 << 30), "need 3 GiB available scratch")
    raw = work / "reference.raw"
    modified = work / "NOT-INSTALLABLE.raw"
    packed = work / "readom-system-v0.1.0.img.zst"
    with raw.open("xb") as out, subprocess.Popen(["zstd", "-q", "-dc", str(packed)], stdout=subprocess.PIPE) as p:
        total = 0
        try:
            for chunk in iter(lambda: p.stdout.read(1024 * 1024), b""):
                total += len(chunk)
                need(total <= 1 << 30, "reference exceeds 1 GiB")
                out.write(chunk)
            need(p.wait() == 0, "zstd decompression failed")
        except BaseException:
            p.kill()
            raise
    need(256 << 20 <= total <= 1 << 30 and total % 4096 == 0, "reference size")
    with raw.open("rb") as f:
        ext4_header(f.read(2048), total)
    fsck(raw)
    original_hash = sha(raw)
    before = work / "build.prop.before"
    dump(raw, "/build.prop", before)
    props = dict(line.split("=", 1) for line in before.read_text().splitlines() if "=" in line and not line.startswith("#"))
    need(props.get("ro.build.version.release") == "8.1.0" and props.get("ro.build.version.sdk") == "27", "unexpected Android release")
    print("REFERENCE", json.dumps({"raw_bytes": total, "raw_sha256": original_hash,
        "android": props["ro.build.version.release"], "sdk": props["ro.build.version.sdk"],
        "type": props.get("ro.build.type")}, sort_keys=True), flush=True)
    for name in ("/app", "/priv-app", "/framework/arm", "/vendor/lib/modules"):
        listing = run("debugfs", "-R", "ls -l " + name, str(raw))
        need(listing.strip(), "empty inventory " + name)
        print("INVENTORY", name, "\n" + listing, flush=True)
    shutil.copyfile(raw, modified)
    marker = work / "marker.txt"
    marker.write_text("Ooonana scratch image edit; NOT INSTALLABLE\n")
    run("debugfs", "-w", "-R", f"write {marker} /etc/ooonana-lab-marker.txt", str(modified))
    returned = work / "marker.readback"
    dump(modified, "/etc/ooonana-lab-marker.txt", returned)
    need(returned.read_bytes() == marker.read_bytes(), "marker readback")
    fsck(modified)
    after = work / "build.prop.after"
    dump(modified, "/build.prop", after)
    need(before.read_bytes() == after.read_bytes(), "build.prop changed")
    changed = sha(modified)
    need(sha(raw) == original_hash and changed != original_hash, "source mutation or edit did not change image")
    need(modified.stat().st_size == raw.stat().st_size, "geometry changed")
    print("LAB PASS", json.dumps({"original_sha256": original_hash, "scratch_sha256": changed,
        "bytes": total, "marker_sha256": hashlib.sha256(marker.read_bytes()).hexdigest(),
        "installable": False}, sort_keys=True), flush=True)

if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"LAB FAIL: {exc}")
