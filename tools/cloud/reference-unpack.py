#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Use source-built ARM unpacker against the immutable public release payload."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

BASE = "https://github.com/hbyxabc/readom/releases/download/v0.1.0/"
NAME = "readom-system-v0.1.0.img.zst"
PACKED_SIZE = 190831781
PACKED_SHA = "497fc91910211839f83d1bff711ad05325fb6ad2778bcdd973feba58f054fc1f"
RAW_SIZE = 536870912
RAW_SHA = "968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a"

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("scratch", type=Path)
    a = p.parse_args()
    a.scratch.mkdir(parents=True, exist_ok=False)
    packed = a.scratch / NAME
    raw = a.scratch / "reference.raw.img"
    try:
        subprocess.run(["curl", "--proto", "=https", "--tlsv1.2", "-fL", "--retry", "1",
                        "--max-time", "60", "--max-filesize", str(PACKED_SIZE), "-o", str(packed), BASE + NAME],
                       check=True)
        if packed.stat().st_size != PACKED_SIZE or sha(packed) != PACKED_SHA:
            raise ValueError("reference packed input mismatch")
        subprocess.run(["/usr/bin/qemu-arm-static", str(a.binary), str(packed), str(PACKED_SIZE), PACKED_SHA,
                        str(raw), str(RAW_SIZE), RAW_SHA], check=True, timeout=90)
        if raw.stat().st_size != RAW_SIZE or sha(raw) != RAW_SHA:
            raise ValueError("reference raw output mismatch")
        subprocess.run(["e2fsck", "-fn", str(raw)], check=True, timeout=30)
        print("REFERENCE_ARM_UNPACK_PASS " + json.dumps({
            "origin": "upstream Readom v0.1.0; not independently compiled Android",
            "packed_bytes": PACKED_SIZE, "packed_sha256": PACKED_SHA,
            "raw_bytes": RAW_SIZE, "raw_sha256": RAW_SHA,
            "unpacker_sha256": sha(a.binary), "physical_boot_verified": False}, sort_keys=True))
    finally:
        packed.unlink(missing_ok=True)
        raw.unlink(missing_ok=True)

if __name__ == "__main__":
    main()
