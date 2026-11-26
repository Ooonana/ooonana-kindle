#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reject stale, incomplete or mismatched kernel bundles; never execute contents."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
KERNEL = {"uImage", "zImage", "kernel.config", "kernel.release", "Module.symvers",
          "System.map", "modules.tar.gz", "module-relocations.json"}
EXPECTED = {"android-core-kernel/" + n for n in KERNEL | {"build-result.json"}} | {
    "unpack/pw3-unpack", "unpack/build-result.json", "source-commit.txt",
    "cloud-host-packages.txt", "team2-kernel-disk.tsv", "team2-kernel-time.txt"}
UNPACK_SOURCES = {"installer/unpack/unpack.c", "installer/unpack/unpack.h",
                  "installer/unpack/main.c", "boot/handoff/sha256.c", "boot/handoff/sha256.h"}

def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def need(value, message):
    if not value:
        raise ValueError(message)

def verify(bundle, commit, root=ROOT):
    need(bool(re.fullmatch("[0-9a-f]{40}", commit)), "invalid source commit")
    paths = list(bundle.rglob("*"))
    need(all(not p.is_symlink() and (p.is_file() or p.is_dir()) for p in paths), "unexpected special file")
    actual = {p.relative_to(bundle).as_posix() for p in paths if p.is_file()}
    need(actual == EXPECTED | {"SHA256SUMS"}, "unexpected/missing bundle files")
    sums = {}
    for line in (bundle / "SHA256SUMS").read_text().splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  \./(.+)", line)
        need(m is not None, "malformed checksum")
        digest, name = m.groups()
        need(name in EXPECTED and name not in sums, "unexpected/duplicate checksum path")
        sums[name] = digest
    need(set(sums) == EXPECTED, "incomplete checksum file")
    for name, digest in sums.items():
        need(sha(bundle / name) == digest, "checksum mismatch: " + name)
    need((bundle / "source-commit.txt").read_text().strip() == commit, "stale source commit")
    lock = json.loads((root / "source-lock.json").read_text())
    k = json.loads((bundle / "android-core-kernel/build-result.json").read_text())
    need(k["profile"] == "android-core" and k["source_lock"] == lock, "kernel pin mismatch")
    expected_patches = {p.relative_to(root).as_posix(): sha(p)
                        for d in ("patches", "patches/android-core")
                        for p in (root / d).glob("*.patch")}
    need(bool(expected_patches) and k["patches"] == expected_patches, "patch ledger mismatch")
    need(set(k["artifacts"]) == KERNEL, "kernel receipt file list")
    for name, record in k["artifacts"].items():
        f = bundle / "android-core-kernel" / name
        need(record["sha256"] == sha(f) and record["bytes"] == f.stat().st_size and f.stat().st_size > 0,
             "kernel receipt mismatch: " + name)
    u = json.loads((bundle / "unpack/build-result.json").read_text())
    f = bundle / "unpack/pw3-unpack"
    need(u["schema"] == 1 and u["binary"] == f.name and u["sha256"] == sha(f)
         and u["bytes"] == f.stat().st_size and f.stat().st_size > 0, "unpack receipt mismatch")
    need(u["zstd_archive_sha256"] == lock["installer_zstd"]["archive_sha256"]
         and u["zstd_version"] == lock["installer_zstd"]["version"], "zstd pin mismatch")
    need(u["sources_sha256"] == {p: sha(root / p) for p in UNPACK_SOURCES}, "unpack sources mismatch")
    print("Verified exact-commit kernel/unpacker artifact hashes; no device/runtime claim")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle", type=Path)
    p.add_argument("commit")
    a = p.parse_args()
    verify(a.bundle, a.commit)
