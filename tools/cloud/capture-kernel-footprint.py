#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Same-job, read-only capture of authentic PW3 target kernel footprint inputs.

Not a build, a stock Kbuild tree, or proof of runtime safety. Never download or
upload any file. Run only after the independently authorized kernel build.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
BUILD = Path("/home/builder/pw3-build/out-android-core")
SOURCE = Path("/home/builder/pw3-build/linux-android-core")
EXPORT = Path("/mnt/build-share/android-core-kernel")
DEST = Path("/mnt/build-share/android-core-footprint")
INPUTS = (".config", "vmlinux", "arch/arm/boot/compressed/vmlinux",
          "arch/arm/boot/zImage", "arch/arm/boot/Image")
DERIVE = ROOT / "boot/handoff/derive_kernel_footprint.py"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def file_record(p):
    need(p.is_file() and not p.is_symlink() and p.stat().st_size > 0, "missing real file: "+str(p))
    with p.open("rb") as f:
        return {"bytes": p.stat().st_size, "sha256": hashlib.file_digest(f, "sha256").hexdigest()}

def check_receipt(receipt, records, locked, derive_sha):
    need(receipt["schema"] == "pw3-kernel-footprint-v1" and receipt["profile"] == "pw3", "wrong footprint profile")
    need(receipt["input_sha256"] == {n: records[n]["sha256"] for n in INPUTS}, "footprint input mismatch")
    need(receipt["locked_source_sha256"] == locked, "decompressor source mismatch")
    need(receipt["script_sha256"] == derive_sha, "derivation source mismatch")
    need(receipt["zimage_bytes"] == records["arch/arm/boot/zImage"]["bytes"], "zImage size mismatch")
    need(receipt["inflated_image_bytes"] == records["arch/arm/boot/Image"]["bytes"], "Image size mismatch")
    need(receipt["derived_from_actual_elf_and_pinned_source"] is True and receipt["gzip_matches_real_image"] is True, "incomplete derivation")
    need(receipt["no_overlap_with_atag_page_or_initramfs_candidate"] is True, "range check failed")
    need(all(receipt[k] is False for k in ("physical_memory_map_bound", "staged_object_bound", "dma_cache_or_recovery_verified", "execute_allowed")), "static proof must not authorize execution")

def main():
    need(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and os.geteuid() != 0, "authorized hosted builder only")
    commit = os.environ.get("GITHUB_SHA", "")
    need(re.fullmatch("[0-9a-f]{40}", commit) is not None, "source commit missing")
    head = subprocess.check_output(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"rev-parse","HEAD"],text=True).strip()
    need(head == commit, "checkout SHA mismatch")
    build_receipt = EXPORT / "build-result.json"
    receipt = json.loads(build_receipt.read_text())
    need(receipt["profile"] == "android-core" and receipt["source_lock"] == json.loads((ROOT/"source-lock.json").read_text()), "kernel build lock mismatch")
    patches = {p.relative_to(ROOT).as_posix(): file_record(p)["sha256"]
               for d in ("patches","patches/android-core") for p in (ROOT/d).glob("*.patch")}
    need(receipt["patches"] == patches and bool(patches), "kernel patch ledger mismatch")
    before = {n:file_record(BUILD/n) for n in INPUTS}
    for n, exported in ((".config","kernel.config"),("arch/arm/boot/zImage","zImage")):
        need(before[n] == file_record(EXPORT/exported) == receipt["artifacts"][exported], "kernel export mismatch: "+n)
    locked = {n:file_record(SOURCE/n)["sha256"] for n in ("arch/arm/boot/compressed/head.S","arch/arm/boot/compressed/vmlinux.lds.in")}
    derive_sha = file_record(DERIVE)["sha256"]
    # Existing derivation checks actual ELF symbols, gzip bytes, source pins and
    # conservative bounds. Do not replace it with guessed ranges.
    DEST.mkdir(exist_ok=False)
    subprocess.run([sys.executable,str(DERIVE),"--profile","pw3","--output",str(DEST/"derivation")],check=True,timeout=120)
    footprint = json.loads((DEST/"derivation/footprint.json").read_text())
    check_receipt(footprint,before,locked,derive_sha)
    # Only the three inputs absent from the normal kernel export are copied.
    # The config/zImage remain in EXPORT; their exact hashes are in this ledger.
    for n in ("vmlinux","arch/arm/boot/compressed/vmlinux","arch/arm/boot/Image"):
        target = DEST/"inputs"/n
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(BUILD/n,target)
        need(file_record(target) == before[n],"copy mismatch: "+n)
    need(before == {n:file_record(BUILD/n) for n in INPUTS},"build inputs mutated")
    for n,exported in ((".config","kernel.config"),("arch/arm/boot/zImage","zImage")):
        need(file_record(EXPORT/exported)==before[n],"export changed: "+n)
    record = {"schema":1,"kind":"actual-kernel-footprint-input-capture","source_commit":commit,
              "kernel_build_receipt":file_record(build_receipt),"inputs":before,"locked_source_sha256":locked,
              "derivation_script_sha256":derive_sha,"footprint":footprint,
              "footprint_json":file_record(DEST/"derivation/footprint.json"),
              "disassembly":file_record(DEST/"derivation/decompressor-disassembly.txt"),
              "retained_in_runner_only":True,"physical_boot_verified":False,"handoff_compiled":False,
              "reference_zimage_match":before["arch/arm/boot/zImage"]["sha256"]=="a60acbbf8eba943391da714b3d4db1b17d1d30f99497670f101b8343a0f306b9"}
    (DEST/"capture.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    print("KERNEL_FOOTPRINT_CAPTURE_PASS "+json.dumps(record,sort_keys=True))

if __name__=="__main__":
    main()
