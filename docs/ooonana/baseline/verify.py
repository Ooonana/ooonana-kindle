#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Read-only baseline artifact gate. No installation, network or root."""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REFERENCE = {
    "Readom.sh": (7828380, "20a7f7e86860ccdb35d05cadf9d7e15e8c3204e952bebff94c828e28401c8ac1"),
    "readom-system-v0.1.0.img.zst": (190831781, "497fc91910211839f83d1bff711ad05325fb6ad2778bcdd973feba58f054fc1f"),
}
SYSTEM, DATA = 536870912, 1879048192


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
        return h.hexdigest()


def checked(path, size, digest):
    need(path.is_file() and not path.is_symlink(), f"missing/nonregular: {path}")
    need(type(size) is int and size > 0 and path.stat().st_size == size, f"size: {path}")
    need(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest), f"invalid hash: {path}")
    need(sha(path) == digest, f"SHA-256: {path}")


def record(path, rec):
    checked(path, rec["bytes"], rec["sha256"])


def load(path):
    return json.loads(path.read_text())


def ext4_header(header, size):
    need(len(header) >= 2048 and header[1080:1082] == b"\x53\xef", "ext4 magic")
    blocks = struct.unpack_from("<I", header, 1028)[0]
    shift = struct.unpack_from("<I", header, 1048)[0]
    need(shift <= 6 and blocks * (1024 << shift) == size, "ext4 geometry")


def prefix(path, count):
    with path.open("rb") as f:
        return f.read(count)


def decompress_check(path, rec, size):
    record(path, rec)
    need(rec["format"] == "zstd" and rec["unpacked_bytes"] == size, "payload format/size")
    h, total, head = hashlib.sha256(), 0, b""
    with subprocess.Popen(["zstd", "-q", "-d", "-c", "--", str(path.resolve())], stdout=subprocess.PIPE) as p:
        try:
            for chunk in iter(lambda: p.stdout.read(1024 * 1024), b""):
                total += len(chunk)
                need(total <= size, "oversized decompressed payload")
                if not head:
                    head = chunk[:2048]
                h.update(chunk)
            need(p.wait() == 0, "zstd decompression failed")
        except BaseException:
            p.kill()
            raise
    need(total == size and h.hexdigest() == rec["unpacked_sha256"], "unpacked digest/size")
    ext4_header(head, size)


def check_export_profile(er, profile):
    need(er["schema"] == 1 and er["build_completed"] is True, "incomplete export")
    need(type(er["installclean"]) is bool, "missing clean-build status")
    if profile == "production":
        need(er["variant"] == "user" and er["installclean"] is True,
             "production requires a clean user build")
    elif profile == "development":
        need(er["variant"] == "userdebug", "development requires userdebug")
    else:
        raise ValueError("unknown verification profile")


def candidate(a):
    k, e, p, n = a.kernel, a.export, a.payload, a.entry
    kr = load(k / "build-result.json")
    er = load(e / "build-result.json")
    pr = load(p / "manifest.json")
    nr = load(n / "build-result.json")
    lr = load(n / "launcher/build-result.json")
    lock = load(ROOT / "source-lock.json")
    need(kr["profile"] == "android-core" and kr["source_lock"] == lock, "kernel profile/lock")
    expected = {str(x.relative_to(ROOT)): sha(x) for folder in [ROOT / "patches", ROOT / "patches/android-core"] for x in folder.glob("*.patch")}
    need(bool(expected) and kr["patches"] == expected, "kernel patch ledger")
    need(sha(ROOT / lock["aosp"]["resolved_manifest"]) == lock["aosp"]["resolved_manifest_sha256"], "AOSP manifest")
    for name in ("uImage", "zImage", "kernel.config", "kernel.release", "Module.symvers", "System.map", "modules.tar.gz", "module-relocations.json"):
        record(k / name, kr["artifacts"][name])
    need(prefix(k / "zImage", 48)[36:40] == b"\x18\x28\x6f\x01", "ARM zImage magic")
    need(prefix(k / "uImage", 4) == b"\x27\x05\x19\x56", "uImage magic")
    check_export_profile(er, a.profile)
    need(er["private_firmware_injected"] is False and er["ramdisk_structure_verified"] is True, "ramdisk status")
    need(er["kernel_receipt_sha256"] == sha(k / "build-result.json"), "kernel/export receipt mismatch")
    for name in ("system.img", "system.raw.img", "ramdisk.img"):
        record(e / name, er["files"][name])
    raw = er["files"]["system.raw.img"]
    need(raw["bytes"] == SYSTEM, "system size")
    ext4_header(prefix(e / "system.raw.img", 2048), SYSTEM)
    component = load(e / "component-manifest.json")
    need(component["build_receipt_sha256"] == er["kernel_receipt_sha256"], "component/kernel receipt")
    need(pr["schema"] == 4 and pr["data_format"] == 1 and pr["built_utc"] == er["built_utc"], "payload metadata")
    v = pr["version"]
    need(isinstance(v, str) and re.fullmatch("[A-Za-z0-9][A-Za-z0-9._-]{0,47}", v), "version")
    system, data = pr["files"]["system"], pr["files"]["data"]
    need(system["name"] == f"readom-system-{v}.img.zst" and data["name"] == f"readom-data-{v}.img.zst", "payload names")
    need(system["unpacked_sha256"] == raw["sha256"] and pr["boot_image_sha256"] == er["boot_image"]["sha256"], "payload/export mismatch")
    decompress_check(p / system["name"], system, SYSTEM)
    decompress_check(p / data["name"], data, DATA)
    need(nr["schema"] == 3 and nr["entry"] == "release" and nr["contains_device_data"] is False, "entry type")
    need(nr["export_receipt_sha256"] == sha(e / "build-result.json"), "entry/export receipt")
    need(nr["system"] == {"path": "android/system.img", **raw} and nr["data"] == f"android/data.img:{DATA}", "entry storage layout")
    need(nr["kernel_release"] == (k / "kernel.release").read_text().strip(), "kernel release")
    need(nr["kernel_sha256"] == sha(k / "zImage") == sha(n / "zImage"), "entry kernel")
    record(n / "public-initramfs.cpio.gz", nr["public_initramfs"])
    need(prefix(n / "public-initramfs.cpio.gz", 2) == b"\x1f\x8b", "initramfs gzip")
    audit = load(n / "module/cache-audit/result.json")
    need(audit["passed"] is True and nr["module_cache_audit_checks"] == len(audit["checks"]) > 0, "module cache audit")
    need(nr["system_modules_checked"] > 0, "no module checks")
    need(nr["launcher"] == "launcher/Readom.sh" and lr["launcher"] == "Readom.sh" and lr["contains_device_data"] is False, "launcher metadata")
    checked(n / nr["launcher"], lr["launcher_bytes"], lr["launcher_sha256"])
    need(lr["kernel_sha256"] == nr["kernel_sha256"] and lr["public_initramfs_sha256"] == nr["public_initramfs"]["sha256"], "launcher boot artifacts")
    need(lr["module_receipt_sha256"] == sha(n / "module/build-result.json"), "launcher module receipt")
    ir = lr["installer"]
    need(ir == nr["installer"] and ir["payload"] == {key: system[key] for key in ("name", "bytes", "sha256")}, "launcher payload")
    need(ir["version"] == v and ir["built_utc"] == pr["built_utc"] and ir["data_format"] == 1 and ir["data_template_sha256"] == data["sha256"] and ir["boot_image_sha256"] == pr["boot_image_sha256"], "launcher manifest binding")
    print(f"PASS: {a.profile} static candidate integrity only; signing, runtime and hardware NOT VERIFIED")


def self_check():
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "fixture"
        f.write_bytes(b"abc")
        checked(f, 3, hashlib.sha256(b"abc").hexdigest())
        for size, digest in [(4, sha(f)), (3, "0" * 64)]:
            try:
                checked(f, size, digest)
            except ValueError:
                pass
            else:
                raise ValueError("negative fixture accepted")
        header = bytearray(2048)
        header[1080:1082] = b"\x53\xef"
        struct.pack_into("<I", header, 1028, 512)
        ext4_header(header, 524288)
        try:
            ext4_header(header, 524289)
        except ValueError:
            pass
        else:
            raise ValueError("invalid geometry accepted")
    clean_user = {"schema": 1, "build_completed": True, "variant": "user", "installclean": True}
    debug = {**clean_user, "variant": "userdebug", "installclean": False}
    check_export_profile(clean_user, "production")
    check_export_profile(debug, "development")
    for receipt, profile in [
        (debug, "production"), (clean_user, "development"),
        ({**clean_user, "installclean": False}, "production"),
        ({**debug, "build_completed": False}, "development"),
        ({**debug, "installclean": "false"}, "development"),
    ]:
        try:
            check_export_profile(receipt, profile)
        except ValueError:
            pass
        else:
            raise ValueError("negative profile fixture accepted")
    print("PASS: synthetic hash/geometry/profile checks (5 negative profile fixtures)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="mode", required=True)
    ref = sub.add_parser("reference")
    ref.add_argument("directory", type=Path)
    can = sub.add_parser("candidate")
    can.add_argument("--profile", choices=("production", "development"), default="production")
    for name in ("kernel", "export", "payload", "entry"):
        can.add_argument("--" + name, type=Path, required=True)
    sub.add_parser("self-check")
    a = ap.parse_args()
    if a.mode == "reference":
        for name, (size, digest) in REFERENCE.items():
            checked(a.directory / name, size, digest)
        print("PASS: matches upstream v0.1.0 asset metadata; NOT a rebuilt OS")
    elif a.mode == "candidate":
        candidate(a)
    else:
        self_check()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL: {exc}")
