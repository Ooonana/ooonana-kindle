#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Reproducible offline ZIP from exact Readom release bytes. Never execute them."""
import base64
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

from verify import REFERENCE, SYSTEM, checked, decompress_check, need, sha

PAYLOAD = "readom-system-v0.1.0.img.zst"
RAW_SHA = "968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a"
TAG_COMMIT = "3d22a5f2f200cfe7c35f076b2438802a4f86f727"
ARCHIVE = "Readom-v0.1.0-upstream-reference-offline.zip"
MARKER = b"\n__PW3_FIRST_KERNEL_HELPER_BASE64__\n"


def installer_check(path):
    script = path.read_bytes()
    need(script.count(MARKER) == 1, "launcher helper marker")
    head, body = script.split(MARKER)
    need(b"# Name: Readom\n" in head and
         b"SELF=/mnt/us/documents/Readom.sh\n" in head, "launcher name/path")
    match = re.search(rb'\[ "\$hash" = ([0-9a-f]{64}) \] \|\| return 1', head)
    need(match is not None, "missing launcher helper hash check")
    helper = base64.b64decode(b"".join(body.splitlines()), validate=True)
    helper_sha = hashlib.sha256(helper).hexdigest()
    need(helper_sha.encode() == match.group(1), "embedded helper SHA-256")
    need(helper[:6] == b"\x7fELF\x01\x01" and helper[6] == 1, "ELF32 little endian")
    etype, machine = struct.unpack_from("<HH", helper, 16)
    need(etype in (2, 3) and machine == 40, "ARM ELF executable")
    phoff = struct.unpack_from("<I", helper, 28)[0]
    entsize, count = struct.unpack_from("<HH", helper, 42)
    need(entsize == 32 and count > 0 and phoff + entsize * count <= len(helper), "ELF program headers")
    types = [struct.unpack_from("<I", helper, phoff + i * entsize)[0] for i in range(count)]
    need(1 in types and 3 not in types, "helper is not static ARM ELF")
    need(bytes.fromhex(REFERENCE[PAYLOAD][1]) in helper and bytes.fromhex(RAW_SHA) in helper,
         "expected compressed/raw digests absent in helper")
    need(PAYLOAD.encode() + b"\0" in helper, "expected payload filename absent in helper")
    # Parse syntax only, never execute the script/helper or mount the image.
    subprocess.run(["/bin/sh", "-n", str(path.resolve())], check=True)
    return {"helper_sha256": helper_sha, "helper_bytes": len(helper),
            "elf": "static ARM ELF32 LE", "payload_digests_present": True}


def zipinfo(name):
    info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    info.compress_type = zipfile.ZIP_STORED
    return info


def write_package(path, source, metadata):
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_STORED) as z:
        for name in sorted(REFERENCE):
            with (source / name).open("rb") as f, z.open(zipinfo("documents/" + name), "w") as dest:
                shutil.copyfileobj(f, dest, 1024 * 1024)
        for name, data in sorted(metadata.items()):
            z.writestr(zipinfo(name), data)


def verify_package(path, metadata):
    expected = {"documents/" + name for name in REFERENCE} | set(metadata)
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        need(len(infos) == len(expected) and {i.filename for i in infos} == expected,
             "unexpected/missing/duplicate ZIP entry")
        for info in infos:
            need(not info.is_dir() and info.compress_type == zipfile.ZIP_STORED and
                 info.date_time == (1980, 1, 1, 0, 0, 0) and
                 info.external_attr == 0o100644 << 16, "ZIP metadata")
            if info.filename in metadata:
                need(info.file_size == len(metadata[info.filename]) and
                     z.read(info) == metadata[info.filename], "ZIP metadata contents")
                continue
            name = info.filename.removeprefix("documents/")
            size, digest = REFERENCE[name]
            need(info.file_size == size, "ZIP member size")
            h = hashlib.sha256()
            with z.open(info) as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    h.update(chunk)
            need(h.hexdigest() == digest, "ZIP member SHA-256")


def rejects(fn):
    try:
        fn()
    except (ValueError, zipfile.BadZipFile):
        return
    raise ValueError("negative fixture unexpectedly accepted")


def main():
    source = Path(sys.argv[1]).resolve()
    need(source.is_dir() and shutil.disk_usage(source).free >= 2 * (1 << 30), "need 2 GiB scratch")
    for name, (size, digest) in REFERENCE.items():
        checked(source / name, size, digest)
    size, digest = REFERENCE[PAYLOAD]
    decompress_check(source / PAYLOAD, {"bytes": size, "sha256": digest,
        "format": "zstd", "unpacked_bytes": SYSTEM, "unpacked_sha256": RAW_SHA}, SYSTEM)
    boot = installer_check(source / "Readom.sh")
    provenance = {"schema": 1, "kind": "upstream-binary-reference-repack",
        "upstream": "https://github.com/hbyxabc/readom/releases/tag/v0.1.0",
        "upstream_tag_commit": TAG_COMMIT, "source_compiled_by_team": False,
        "functional_changes": False, "hardware_verified_by_team": False,
        "installation_approved": False, "system_raw_bytes": SYSTEM, "system_raw_sha256": RAW_SHA,
        "files": {name: {"bytes": n, "sha256": h} for name, (n, h) in REFERENCE.items()},
        "launcher": boot}
    metadata = {
        "PROVENANCE.json": (json.dumps(provenance, indent=2, sort_keys=True) + "\n").encode(),
        "SHA256SUMS": "".join(f"{REFERENCE[n][1]}  documents/{n}\n" for n in sorted(REFERENCE)).encode(),
        "README.txt": (b"Unmodified upstream Readom v0.1.0 reference; not an Ooonana source build.\n"
            b"PW3 5.16.2.1.1 only. Both files belong directly in Kindle documents/.\n"
            b"No installation approval; hardware acceptance is a separate HQ gate.\n"
            b"Upstream instructions, licenses and corresponding sources: "
            b"https://github.com/hbyxabc/readom/releases/tag/v0.1.0\n")
    }
    first, second = source / ARCHIVE, source / ("repeat-" + ARCHIVE)
    write_package(first, source, metadata)
    verify_package(first, metadata)
    write_package(second, source, metadata)
    verify_package(second, metadata)
    need(first.stat().st_size == second.stat().st_size and sha(first) == sha(second),
         "repack is not deterministic")
    wrong = source / "wrong-launcher.sh"
    original = (source / "Readom.sh").read_bytes()
    wrong.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    rejects(lambda: checked(wrong, *REFERENCE["Readom.sh"]))
    badzip = source / "wrong.zip"
    with zipfile.ZipFile(badzip, "x") as z:
        z.writestr(zipinfo("documents/Readom.sh"), original)
    rejects(lambda: verify_package(badzip, metadata))
    for name, (n, h) in REFERENCE.items():
        checked(source / name, n, h)
    print("REFERENCE PACKAGE PASS", json.dumps({"archive": ARCHIVE,
        "archive_bytes": first.stat().st_size, "archive_sha256": sha(first),
        "reproducible": True, "verified_members": 5, "negative_fixtures": 2,
        "upstream_binaries": True, "hardware_tested": False, **boot}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        sys.exit(f"REFERENCE PACKAGE FAIL: {exc}")
